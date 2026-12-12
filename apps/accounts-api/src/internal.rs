//! How the product services (Notes, Journal, …) use these accounts.
//!
//! - A product reads the session cookie on its own origin and asks `GET /internal/session`
//!   who it belongs to. The cookie never needs to leave the browser for anything else.
//! - Before a product stores anything, it reserves the bytes here with `POST /internal/usage`.
//!   The plan's storage limit covers every app together, so this is the one place it is
//!   checked. Only sizes are ever sent, never content.
//! - Each product recounts what it really stores now and then and sends the totals with
//!   `PUT /internal/usage`, which fixes any drift left by a crash between reserving and writing.
//! - When an account is deleted, every product is asked to delete that user's data first,
//!   with `POST {product}/internal/purge`.
//! - When a paid plan ended long ago and they still store more than the free plan holds, every
//!   product is asked to delete that user's files, with `POST {product}/internal/purge-files`.
//!
//! Both directions carry `Authorization: Bearer INTERNAL_TOKEN`. The routes are also kept off
//! the public internet by the proxy, which only forwards `/api/…`.

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{auth, util::{ct_eq, ApiError}, AppState};

/// Header a product uses to pass the session token it read from the cookie.
pub const SESSION_HEADER: &str = "x-prefill-session";

#[derive(Clone, Debug, PartialEq)]
pub struct App {
    pub id: String,
    /// Public address, for links in emails. No trailing slash.
    pub url: String,
    /// Where its service listens inside the network, for purges. None if it keeps no data.
    pub internal: Option<String>,
}

/// `APPS` lists the products, one per entry, separated by commas:
/// `id=https://public.address` or `id=https://public.address|http://service:8080`.
/// e.g. `notes=https://notes.prefill.here|http://notes-api:8080,journal=https://journal.prefill.here|http://journal-api:8080`
pub fn parse_apps(text: &str) -> anyhow::Result<Vec<App>> {
    let mut apps = Vec::new();
    for entry in text.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (id, rest) = entry.split_once('=').ok_or_else(|| anyhow::anyhow!("APPS entry {entry:?} needs id=address"))?;
        let (url, internal) = match rest.split_once('|') {
            Some((u, i)) => (u, Some(i.trim().trim_end_matches('/').to_owned())),
            None => (rest, None),
        };
        let url = url.trim().trim_end_matches('/').to_owned();
        anyhow::ensure!(!id.trim().is_empty(), "APPS entry {entry:?} has no id");
        anyhow::ensure!(url.starts_with("https://") || url.starts_with("http://"), "APPS address for {id} must start with http:// or https://");
        if let Some(i) = &internal {
            anyhow::ensure!(i.starts_with("http://") || i.starts_with("https://"), "APPS service address for {id} must start with http:// or https://");
        }
        apps.push(App { id: id.trim().to_owned(), url, internal });
    }
    anyhow::ensure!(!apps.is_empty(), "APPS must name at least one product, e.g. notes=https://notes.prefill.here|http://notes-api:8080");
    Ok(apps)
}

pub fn apps_from_env() -> anyhow::Result<Vec<App>> {
    parse_apps(&std::env::var("APPS").unwrap_or_default())
}

/// The product a request came from, by its `Origin`, so emails link back to the app the person
/// is using. Falls back to the first product.
pub fn app_url<'a>(state: &'a AppState, headers: &HeaderMap) -> &'a str {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or("");
    state.apps.iter().find(|a| a.url == origin).unwrap_or(&state.apps[0]).url.as_str()
}

fn allowed(state: &AppState, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| ct_eq(t.as_bytes(), state.internal_token.as_bytes()))
}

#[derive(Serialize)]
pub struct SessionUser {
    id: Uuid,
    email: String,
    email_verified: bool,
    /// The person's plan, which covers every prefill app.
    plan: PlanOut,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct PlanOut {
    id: String,
    name: String,
    /// True on the paid plan.
    paid: bool,
    storage_limit_bytes: i64,
    /// Across every app.
    storage_used_bytes: i64,
}

/// Who a session token belongs to. 401 when the session is gone or expired.
pub async fn session(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<SessionUser>, ApiError> {
    if !allowed(&state, &headers) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    let token = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|t| !t.is_empty() && t.len() <= 128)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let u = auth::user_for_token(&state, token).await?;
    Ok(Json(SessionUser {
        id: u.id,
        email: u.email,
        email_verified: u.email_verified_at.is_some(),
        plan: PlanOut {
            paid: u.plan_id != "free",
            id: u.plan_id,
            name: u.plan_name,
            storage_limit_bytes: u.storage_limit_bytes,
            storage_used_bytes: u.storage_used_bytes,
        },
    }))
}

/// Ask every product to delete this user's data. Any failure stops the account deletion, so
/// the person can try again rather than lose their login with data still held somewhere.
pub async fn purge_everywhere(state: &AppState, user: Uuid) -> Result<(), ApiError> {
    for app in state.apps.iter() {
        let Some(base) = &app.internal else { continue };
        let res = state
            .http
            .post(format!("{base}/internal/purge"))
            .bearer_auth(state.internal_token.as_ref())
            .json(&serde_json::json!({ "user_id": user }))
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => {
                tracing::error!(app = %app.id, status = %r.status(), "product refused to delete user data");
                return Err(ApiError(StatusCode::BAD_GATEWAY, "delete_failed"));
            }
            Err(e) => {
                tracing::error!(app = %app.id, error = %e, "product could not be reached to delete user data");
                return Err(ApiError(StatusCode::BAD_GATEWAY, "delete_failed"));
            }
        }
    }
    Ok(())
}

/// Ask every product to delete this user's files, keeping their records. Returns how many went.
/// Stops at the first failure; what was already deleted stays deleted, so trying again finishes it.
pub async fn purge_files(state: &AppState, user: Uuid) -> anyhow::Result<u64> {
    #[derive(Deserialize)]
    struct Purged {
        deleted: u64,
    }
    let mut total = 0;
    for app in state.apps.iter() {
        let Some(base) = &app.internal else { continue };
        let purged: Purged = state
            .http
            .post(format!("{base}/internal/purge-files"))
            .bearer_auth(state.internal_token.as_ref())
            .json(&serde_json::json!({ "user_id": user }))
            // Thousands of files are deleted one by one, far longer than the usual timeout.
            .timeout(std::time::Duration::from_secs(10 * 60))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        total += purged.deleted;
    }
    Ok(total)
}

// ── usage ───────────────────────────────────────────────────────────────

fn valid_app(app: &str) -> bool {
    !app.is_empty() && app.len() <= 32 && app.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Deserialize)]
pub struct Adjust {
    user_id: Uuid,
    /// Which product the bytes belong to, e.g. `notes`.
    app: String,
    /// Bytes to add (positive, checked against the plan) or give back (negative, always allowed).
    delta: i64,
    /// Chosen by the product for this change. A retry with the same id is counted once.
    op_id: Uuid,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct UsageOut {
    /// This person's total across every app, after the change.
    pub(crate) used: i64,
    pub(crate) limit: i64,
    /// This app's share, after the change.
    pub(crate) app_used: i64,
}

/// What `adjust` decided, before anything is written. Pure, so the rules are easy to test.
#[derive(Debug, PartialEq)]
pub(crate) enum Decision {
    /// Store the app's new total.
    Apply(i64),
    /// Over the plan: nothing changes.
    Full,
}

/// Growing is refused when it would take the total past the limit; shrinking is always allowed
/// (someone over their limit after a downgrade must be able to delete), and never goes below 0.
pub(crate) fn decide(total: i64, app_used: i64, limit: i64, delta: i64) -> Decision {
    if delta > 0 && total.checked_add(delta).is_none_or(|t| t > limit) {
        return Decision::Full;
    }
    Decision::Apply(app_used.saturating_add(delta).max(0))
}

/// Reserve or give back storage. The person's row is locked for the whole change, so writes from
/// several apps or devices at once are applied one after another and the limit holds exactly.
pub async fn adjust(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<Adjust>) -> Result<Json<UsageOut>, ApiError> {
    if !allowed(&state, &headers) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    if !valid_app(&req.app) || req.delta.unsigned_abs() > (1u64 << 40) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    adjust_usage(&state.db, req.user_id, &req.app, req.delta, req.op_id).await.map(Json)
}

pub(crate) async fn adjust_usage(db: &sqlx::PgPool, user: Uuid, app: &str, delta: i64, op_id: Uuid) -> Result<UsageOut, ApiError> {
    let mut tx = db.begin().await.map_err(auth::db_error)?;
    let row: Option<(i64, bool)> = sqlx::query_as(
        "SELECT p.storage_limit_bytes, u.email_verified_at IS NOT NULL
         FROM users u JOIN plans p ON p.id = u.plan_id WHERE u.id = $1 FOR UPDATE OF u",
    )
    .bind(user)
    .fetch_optional(&mut *tx)
    .await
    .map_err(auth::db_error)?;
    let Some((limit, verified)) = row else { return Err(ApiError(StatusCode::NOT_FOUND, "no_user")) };
    let (total, app_used): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(sum(bytes), 0)::BIGINT, COALESCE(sum(bytes) FILTER (WHERE app = $2), 0)::BIGINT
         FROM storage_usage WHERE user_id = $1",
    )
    .bind(user)
    .bind(app)
    .fetch_one(&mut *tx)
    .await
    .map_err(auth::db_error)?;
    let seen = sqlx::query("INSERT INTO usage_ops (user_id, op_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(user)
        .bind(op_id)
        .execute(&mut *tx)
        .await
        .map_err(auth::db_error)?
        .rows_affected()
        == 0;
    if seen {
        // A retry of a change already counted: report where things stand, change nothing.
        return Ok(UsageOut { used: total, limit, app_used });
    }
    if delta > 0 && !verified {
        return Err(ApiError(StatusCode::FORBIDDEN, "email_unverified"));
    }
    match decide(total, app_used, limit, delta) {
        Decision::Full => Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "storage_full")),
        Decision::Apply(next) => {
            sqlx::query(
                "INSERT INTO storage_usage (user_id, app, bytes, updated_at) VALUES ($1, $2, $3, now())
                 ON CONFLICT (user_id, app) DO UPDATE SET bytes = EXCLUDED.bytes, updated_at = now()",
            )
            .bind(user)
            .bind(app)
            .bind(next)
            .execute(&mut *tx)
            .await
            .map_err(auth::db_error)?;
            tx.commit().await.map_err(auth::db_error)?;
            Ok(UsageOut { used: total - app_used + next, limit, app_used: next })
        }
    }
}

#[derive(Deserialize)]
pub struct Recount {
    app: String,
    /// What the product really stores for each person it counted, in bytes. A person it stores
    /// nothing for can be sent as 0 or left out.
    totals: Vec<RecountRow>,
}

#[derive(Deserialize)]
pub struct RecountRow {
    user_id: Uuid,
    bytes: i64,
}

#[derive(Serialize)]
pub struct RecountOut {
    /// People whose count was wrong and is now fixed.
    pub(crate) fixed: u64,
    /// People left alone because their count changed in the last few minutes; the next recount
    /// looks again.
    pub(crate) busy: u64,
}

/// How long after a reservation a recount leaves that count alone.
const RECOUNT_QUIET: &str = "10 minutes";

/// A product's own recount, which replaces its share for each person named. This is what fixes
/// drift, such as bytes reserved by a request that then crashed before writing. A count changed
/// in the last few minutes is left alone, because the product may have counted a moment before
/// one of its own writes landed. Never refused for being over the limit: the recount is what is
/// really stored.
pub async fn recount(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<Recount>) -> Result<Json<RecountOut>, ApiError> {
    if !allowed(&state, &headers) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden"));
    }
    if !valid_app(&req.app) || req.totals.len() > 10_000 || req.totals.iter().any(|r| r.bytes < 0) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let rows: Vec<(Uuid, i64)> = req.totals.iter().map(|r| (r.user_id, r.bytes)).collect();
    apply_recount(&state.db, &req.app, &rows).await.map(Json)
}

pub(crate) async fn apply_recount(db: &sqlx::PgPool, app: &str, rows: &[(Uuid, i64)]) -> Result<RecountOut, ApiError> {
    let (mut fixed, mut busy) = (0, 0);
    for &(user_id, bytes) in rows {
        let mut tx = db.begin().await.map_err(auth::db_error)?;
        let exists: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(auth::db_error)?;
        if exists.is_none() {
            continue;
        }
        let was: Option<(i64, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT bytes, updated_at > now() - interval '{RECOUNT_QUIET}' FROM storage_usage WHERE user_id = $1 AND app = $2"
        )))
        .bind(user_id)
        .bind(app)
        .fetch_optional(&mut *tx)
        .await
        .map_err(auth::db_error)?;
        let (was, recent) = was.unwrap_or((0, false));
        if was != bytes && recent {
            busy += 1;
        } else if was != bytes {
            tracing::warn!(user = %user_id, app = %app, was, now = bytes, "storage count drifted; fixed");
            sqlx::query(
                "INSERT INTO storage_usage (user_id, app, bytes) VALUES ($1, $2, $3)
                 ON CONFLICT (user_id, app) DO UPDATE SET bytes = EXCLUDED.bytes",
            )
            .bind(user_id)
            .bind(app)
            .bind(bytes)
            .execute(&mut *tx)
            .await
            .map_err(auth::db_error)?;
            fixed += 1;
        }
        tx.commit().await.map_err(auth::db_error)?;
    }
    Ok(RecountOut { fixed, busy })
}

/// Forget retry ids older than a week; a product never retries that late.
pub async fn prune_usage_ops(db: &sqlx::PgPool) -> anyhow::Result<u64> {
    Ok(sqlx::query("DELETE FROM usage_ops WHERE created_at < now() - interval '7 days'").execute(db).await?.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_parse() {
        let apps = parse_apps("notes=https://notes.prefill.here/|http://notes-api:8080, journal=https://journal.prefill.here").unwrap();
        assert_eq!(apps[0], App { id: "notes".into(), url: "https://notes.prefill.here".into(), internal: Some("http://notes-api:8080".into()) });
        assert_eq!(apps[1].internal, None);
        assert!(parse_apps("").is_err());
        assert!(parse_apps("notes").is_err());
        assert!(parse_apps("notes=ftp://x").is_err());
    }

    #[test]
    fn usage_rules() {
        // within the limit, and exactly at it
        assert_eq!(decide(40, 10, 100, 60), Decision::Apply(70));
        assert_eq!(decide(40, 10, 100, 61), Decision::Full);
        // giving back is always allowed, even far over the limit after a downgrade
        assert_eq!(decide(500, 400, 100, -50), Decision::Apply(350));
        // and never goes below zero
        assert_eq!(decide(10, 10, 100, -50), Decision::Apply(0));
        // over the limit, nothing more fits, however small
        assert_eq!(decide(500, 400, 100, 1), Decision::Full);
        // a zero change always applies
        assert_eq!(decide(500, 400, 100, 0), Decision::Apply(400));
        // no overflow
        assert_eq!(decide(i64::MAX - 1, 0, i64::MAX, 5), Decision::Full);
        assert!(valid_app("notes") && !valid_app("") && !valid_app("Notes") && !valid_app("a/b"));
    }
}
