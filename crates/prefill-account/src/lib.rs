//! How a prefill product (Notes, Journal, Tasks, …) uses the shared prefill account.
//!
//! The accounts service owns sign-in, sessions, the plan and the storage limit for every app.
//! A product keeps only its own data, keyed by the person's id. This crate is all a product
//! needs to talk to it:
//!
//! - [`Accounts::session`] (or the [`Signed`] extractor): who sent this request, and their plan.
//! - [`Accounts::reserve`] before storing anything, [`Accounts::release`] after deleting.
//! - [`Accounts::recount`] now and then, with what the product really stores, to fix drift.
//! - [`Accounts::is_internal`] to guard the product's own `POST /internal/purge`, which the
//!   accounts service calls before it deletes an account.
//!
//! Configuration, from the environment ([`Accounts::from_env`]):
//! `ACCOUNTS_URL` (e.g. `http://accounts-api:8090`), `INTERNAL_TOKEN` (the same secret the
//! accounts service has, at least 32 characters) and `APP_ID` (e.g. `journal`).
//!
//! ```ignore
//! #[derive(Clone)]
//! struct AppState { accounts: Arc<Accounts>, /* … */ }
//! impl FromRef<AppState> for Arc<Accounts> { fn from_ref(s: &AppState) -> Self { s.accounts.clone() } }
//!
//! async fn put(Signed(me): Signed, State(state): State<AppState>, body: Bytes) -> Result<…> {
//!     me.require_verified()?;
//!     let grown = new_size - old_size;
//!     let op = Uuid::new_v4();
//!     state.accounts.reserve(me.id, grown, op).await?;   // 413 storage_full when it won't fit
//!     if let Err(e) = write(&state.db, …).await {
//!         let _ = state.accounts.release(me.id, grown).await; // give it back
//!         return Err(e);
//!     }
//!     …
//! }
//! ```

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{header, request::Parts, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use uuid::Uuid;

/// The shared session cookie, set by the accounts service for every prefill subdomain.
pub const COOKIE: &str = "prefill_session";
/// Notes' own cookie from before the shared account, still read until it expires.
pub const LEGACY_COOKIE: &str = "session";
/// How long a session check is remembered. A signed-out device keeps working for at most this
/// long in a product; plans and storage are always checked fresh where it matters.
const CACHE_FOR: Duration = Duration::from_secs(15);
const CACHE_MAX: usize = 10_000;

/// The person behind a request.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Session {
    pub id: Uuid,
    pub email: String,
    /// Unverified accounts can sign in but can't store anything yet.
    pub email_verified: bool,
    pub plan: Plan,
}

/// The person's plan, which covers every prefill app, and what they store across all of them.
/// From a cached session check, so use it for display; [`Accounts::reserve`] is the real check.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Plan {
    pub id: String,
    pub name: String,
    /// True on the paid plan.
    pub paid: bool,
    pub storage_limit_bytes: i64,
    pub storage_used_bytes: i64,
}

impl Session {
    /// Refuse with `403 email_unverified` until the address is confirmed.
    pub fn require_verified(&self) -> Result<(), Error> {
        if self.email_verified { Ok(()) } else { Err(Error::Unverified) }
    }
}

/// Storage across every app after a change.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq)]
pub struct Usage {
    /// The person's total across every app.
    pub used: i64,
    pub limit: i64,
    /// This app's share.
    pub app_used: i64,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// No session, or it ended. 401.
    Unauthorized,
    /// The address isn't confirmed yet. 403.
    Unverified,
    /// The plan's storage is full across every app. 413.
    StorageFull,
    /// The accounts service couldn't be reached or answered oddly. 503; try again.
    Unavailable,
}

impl Error {
    pub fn status(&self) -> StatusCode {
        match self {
            Error::Unauthorized => StatusCode::UNAUTHORIZED,
            Error::Unverified => StatusCode::FORBIDDEN,
            Error::StorageFull => StatusCode::PAYLOAD_TOO_LARGE,
            Error::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The `error` code in the JSON body, the same codes the accounts service uses.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Unauthorized => "unauthorized",
            Error::Unverified => "email_unverified",
            Error::StorageFull => "storage_full",
            Error::Unavailable => "accounts_unavailable",
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.status(), Json(serde_json::json!({ "ok": false, "error": self.code() }))).into_response()
    }
}

pub struct Accounts {
    base: String,
    token: String,
    app: String,
    http: reqwest::Client,
    cache: Mutex<HashMap<[u8; 32], (Instant, Session)>>,
}

impl Accounts {
    pub fn new(base: &str, token: &str, app: &str) -> Result<Self, String> {
        if token.len() < 32 {
            return Err("INTERNAL_TOKEN must be at least 32 characters, the same value the accounts service has".into());
        }
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err("ACCOUNTS_URL must start with http:// or https://".into());
        }
        if app.is_empty() || !app.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err("APP_ID must be lowercase letters, digits and -, e.g. journal".into());
        }
        let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().map_err(|e| e.to_string())?;
        Ok(Self { base: base.trim_end_matches('/').to_owned(), token: token.to_owned(), app: app.to_owned(), http, cache: Mutex::new(HashMap::new()) })
    }

    pub fn from_env() -> Result<Self, String> {
        let get = |k: &str| std::env::var(k).unwrap_or_default();
        Self::new(&get("ACCOUNTS_URL"), &get("INTERNAL_TOKEN"), &get("APP_ID"))
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    /// Who sent this request, from the session cookie.
    pub async fn session(&self, headers: &HeaderMap) -> Result<Session, Error> {
        let token = cookie_token(headers).ok_or(Error::Unauthorized)?;
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if let Some((at, s)) = self.cache.lock().await.get(&key) {
            if at.elapsed() < CACHE_FOR {
                return Ok(s.clone());
            }
        }
        let res = self
            .http
            .get(format!("{}/internal/session", self.base))
            .bearer_auth(&self.token)
            .header("x-prefill-session", token)
            .send()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "accounts service unreachable");
                Error::Unavailable
            })?;
        match res.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => {
                self.cache.lock().await.remove(&key);
                return Err(Error::Unauthorized);
            }
            status => {
                tracing::error!(%status, "accounts service refused a session check");
                return Err(Error::Unavailable);
            }
        }
        let session: Session = res.json().await.map_err(|_| Error::Unavailable)?;
        let mut cache = self.cache.lock().await;
        if cache.len() >= CACHE_MAX {
            cache.retain(|_, (at, _)| at.elapsed() < CACHE_FOR);
            if cache.len() >= CACHE_MAX {
                cache.clear();
            }
        }
        cache.insert(key, (Instant::now(), session.clone()));
        Ok(session)
    }

    /// Reserve `bytes` more for this app before storing them. Refused with
    /// [`Error::StorageFull`] when the person's plan can't hold them across every app. `op_id`
    /// is chosen by the caller once per change: retrying with the same id counts once, so it
    /// is always safe to retry after a timeout.
    pub async fn reserve(&self, user: Uuid, bytes: i64, op_id: Uuid) -> Result<Usage, Error> {
        self.change(user, bytes.max(0), op_id).await
    }

    /// Give back `bytes` after deleting or shrinking something, or after a write that failed
    /// once its bytes were reserved. Never refused for being over the limit.
    pub async fn release(&self, user: Uuid, bytes: i64) -> Result<Usage, Error> {
        if bytes <= 0 {
            return self.change(user, 0, Uuid::new_v4()).await;
        }
        self.change(user, -bytes, Uuid::new_v4()).await
    }

    async fn change(&self, user: Uuid, delta: i64, op_id: Uuid) -> Result<Usage, Error> {
        let body = serde_json::json!({ "user_id": user, "app": self.app, "delta": delta, "op_id": op_id });
        // One retry with the same op id: a reply lost on the way back is counted once.
        for attempt in 0..2 {
            let res = self.http.post(format!("{}/internal/usage", self.base)).bearer_auth(&self.token).json(&body).send().await;
            let res = match res {
                Ok(r) => r,
                Err(e) if attempt == 0 => {
                    tracing::warn!(error = %e, "storage change failed; retrying once");
                    continue;
                }
                Err(e) => {
                    tracing::error!(error = %e, "accounts service unreachable for a storage change");
                    return Err(Error::Unavailable);
                }
            };
            return match res.status() {
                StatusCode::OK => res.json().await.map_err(|_| Error::Unavailable),
                StatusCode::PAYLOAD_TOO_LARGE => Err(Error::StorageFull),
                StatusCode::FORBIDDEN => {
                    // Either the person hasn't confirmed their address, or this product's token
                    // is wrong; only the first is the person's to fix.
                    let body: serde_json::Value = res.json().await.unwrap_or_default();
                    if body["error"] == "email_unverified" {
                        Err(Error::Unverified)
                    } else {
                        tracing::error!("accounts service refused this product's internal token");
                        Err(Error::Unavailable)
                    }
                }
                StatusCode::NOT_FOUND => Err(Error::Unauthorized),
                status => {
                    tracing::error!(%status, "accounts service refused a storage change");
                    Err(Error::Unavailable)
                }
            };
        }
        Err(Error::Unavailable)
    }

    /// Replace this app's share for each person with what it really stores, in bytes. Call it
    /// from a periodic job (hourly is plenty) with every person the app holds data for. Counts
    /// changed in the last few minutes are left alone, so a write in flight is never undone.
    /// Returns how many counts were wrong and fixed.
    pub async fn recount(&self, totals: &[(Uuid, i64)]) -> Result<u64, Error> {
        let mut fixed = 0;
        for chunk in totals.chunks(5_000) {
            let rows: Vec<_> = chunk.iter().map(|(u, b)| serde_json::json!({ "user_id": u, "bytes": b })).collect();
            let res = self
                .http
                .put(format!("{}/internal/usage", self.base))
                .bearer_auth(&self.token)
                .json(&serde_json::json!({ "app": self.app, "totals": rows }))
                .send()
                .await
                .map_err(|_| Error::Unavailable)?;
            if !res.status().is_success() {
                return Err(Error::Unavailable);
            }
            let out: serde_json::Value = res.json().await.map_err(|_| Error::Unavailable)?;
            fixed += out["fixed"].as_u64().unwrap_or(0);
        }
        Ok(fixed)
    }

    /// True when a request carries the shared internal token: use it to guard the product's
    /// `POST /internal/purge`.
    pub fn is_internal(&self, headers: &HeaderMap) -> bool {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| ct_eq(t.as_bytes(), self.token.as_bytes()))
    }
}

/// The body the accounts service sends to `POST {product}/internal/purge`.
#[derive(Debug, Deserialize)]
pub struct Purge {
    pub user_id: Uuid,
}

/// The signed-in person, as an axum extractor. Rejects with 401 when there is no session.
pub struct Signed(pub Session);

impl<S> FromRequestParts<S> for Signed
where
    Arc<Accounts>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let accounts = Arc::<Accounts>::from_ref(state);
        accounts.session(&parts.headers).await.map(Signed)
    }
}

/// The session token from the shared cookie, or from Notes' older cookie.
pub fn cookie_token(headers: &HeaderMap) -> Option<&str> {
    named_cookie(headers, COOKIE).or_else(|| named_cookie(headers, LEGACY_COOKIE))
}

fn named_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; prefill_session=new; session=old"));
        assert_eq!(cookie_token(&h), Some("new"));
        h.insert(header::COOKIE, HeaderValue::from_static("session=old"));
        assert_eq!(cookie_token(&h), Some("old"));
        h.insert(header::COOKIE, HeaderValue::from_static("prefill_session=; x=1"));
        assert_eq!(cookie_token(&h), None);
    }

    #[test]
    fn config_is_checked() {
        assert!(Accounts::new("http://accounts-api:8080", "short", "notes").is_err());
        assert!(Accounts::new("accounts-api:8080", &"x".repeat(32), "notes").is_err());
        assert!(Accounts::new("http://accounts-api:8080", &"x".repeat(32), "Notes").is_err());
        assert!(Accounts::new("http://accounts-api:8080/", &"x".repeat(32), "notes").is_ok());
    }

    #[test]
    fn internal_token() {
        let a = Accounts::new("http://x", &"t".repeat(32), "notes").unwrap();
        let mut h = HeaderMap::new();
        assert!(!a.is_internal(&h));
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", "t".repeat(32))).unwrap());
        assert!(a.is_internal(&h));
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", "u".repeat(32))).unwrap());
        assert!(!a.is_internal(&h));
    }

    #[test]
    fn errors_map_to_the_service_codes() {
        assert_eq!(Error::StorageFull.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(Error::StorageFull.code(), "storage_full");
        assert_eq!(Error::Unverified.code(), "email_unverified");
    }
}
