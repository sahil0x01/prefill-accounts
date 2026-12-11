//! Accounts and sessions.
//!
//! The browser derives an *auth key* and an *encryption key* from the password
//! (Argon2id, then a KDF split). Only the auth key is sent, and it is hashed
//! again here, so the server can check a login but can't decrypt anything.
//! Everything else in the key bundle is ciphertext or a public key.

use std::net::SocketAddr;

use argon2::{Algorithm, Argon2, Params, Version};
use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    util::{b64_decode, b64_encode, client_ip, ct_eq, normalize_email, ApiError, Done},
    mail::verification_email,
    AppState,
};

/// One cookie for every prefill product (with `Domain` set, it reaches every subdomain).
pub(crate) const COOKIE: &str = "prefill_session";
/// The host-only cookie prefill Notes used before accounts were shared. Still read, so people
/// signed in to Notes then stay signed in after their sessions move here.
pub(crate) const LEGACY_COOKIE: &str = "session";
const SESSION_DAYS: i64 = 30;
const VERIFY_HOURS: i64 = 24;

/// Defaults the browser uses for new accounts (libsodium's interactive-plus
/// profile). The server only enforces the bounds in `valid_kdf`.
const DEFAULT_OPS: u32 = 3;
const DEFAULT_MEM_KIB: u32 = 65_536;

/// Server-side hash of the auth key: Argon2id, OWASP's minimum profile.
const AUTH_MEM_KIB: u32 = 19_456;
const AUTH_OPS: u32 = 2;

/// xchacha20poly1305: 24-byte nonce + 32-byte key + 16-byte tag.
const WRAPPED_KEY_LEN: usize = 72;

#[derive(Serialize, Deserialize)]
pub struct Kdf {
    pub(crate) salt: String,
    pub(crate) opslimit: u32,
    pub(crate) memlimit_kib: u32,
}

#[derive(Deserialize)]
pub struct Keys {
    wrapped_account_key: String,
    recovery_wrapped_account_key: String,
    public_key: String,
    wrapped_private_key: String,
    /// Proof of holding the recovery key; we keep only a hash of it.
    recovery_auth_key: String,
}

#[derive(Deserialize)]
pub struct SignupRequest {
    email: String,
    auth_key: String,
    kdf: Kdf,
    keys: Keys,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    token: String,
}

#[derive(Deserialize)]
pub struct PreloginRequest {
    email: String,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    email: String,
    auth_key: String,
}

#[derive(FromRow)]
pub(crate) struct UserRow {
    pub(crate) id: Uuid,
    pub(crate) email: String,
    pub(crate) email_verified_at: Option<DateTime<Utc>>,
    recovery_key_set: bool,
    pub(crate) auth_salt: Vec<u8>,
    pub(crate) auth_hash: Vec<u8>,
    kdf_salt: Vec<u8>,
    kdf_opslimit: i32,
    kdf_memlimit_kib: i32,
    wrapped_account_key: Vec<u8>,
    public_key: Vec<u8>,
    wrapped_private_key: Vec<u8>,
    pub(crate) plan_id: String,
    pub(crate) plan_name: String,
    pub(crate) storage_limit_bytes: i64,
    pub(crate) storage_used_bytes: i64,
}

macro_rules! select_user {
    ($where:literal) => {
        concat!(
            "SELECT u.id, u.email, u.email_verified_at, (u.recovery_auth_hash IS NOT NULL) AS recovery_key_set, u.auth_salt, u.auth_hash, u.kdf_salt, u.kdf_opslimit, u.kdf_memlimit_kib,
                    u.wrapped_account_key, u.public_key, u.wrapped_private_key,
                    u.plan_id, p.name AS plan_name, p.storage_limit_bytes,
                    COALESCE((SELECT sum(s.bytes) FROM storage_usage s WHERE s.user_id = u.id), 0)::BIGINT AS storage_used_bytes
             FROM users u JOIN plans p ON p.id = u.plan_id WHERE ",
            $where
        )
    };
}

#[derive(Serialize)]
pub struct Me {
    user: MeUser,
    kdf: Kdf,
    keys: MeKeys,
    plan: MePlan,
}

/// The person's plan, which covers every prefill app, and what they store across all of them.
#[derive(Serialize)]
struct MePlan {
    id: String,
    name: String,
    storage_limit_bytes: i64,
    storage_used_bytes: i64,
}

#[derive(Serialize)]
struct MeUser {
    id: Uuid,
    email: String,
    /// Unverified accounts can sign in but can't store anything yet.
    email_verified: bool,
    /// False for accounts made before recovery keys could be used; they can make one in Security.
    recovery_key_set: bool,
}

#[derive(Serialize)]
struct MeKeys {
    wrapped_account_key: String,
    public_key: String,
    wrapped_private_key: String,
}

impl From<UserRow> for Me {
    fn from(u: UserRow) -> Self {
        Me {
            user: MeUser { id: u.id, email: u.email, email_verified: u.email_verified_at.is_some(), recovery_key_set: u.recovery_key_set },
            kdf: Kdf {
                salt: b64_encode(&u.kdf_salt),
                opslimit: u.kdf_opslimit as u32,
                memlimit_kib: u.kdf_memlimit_kib as u32,
            },
            keys: MeKeys {
                wrapped_account_key: b64_encode(&u.wrapped_account_key),
                public_key: b64_encode(&u.public_key),
                wrapped_private_key: b64_encode(&u.wrapped_private_key),
            },
            plan: MePlan { id: u.plan_id, name: u.plan_name, storage_limit_bytes: u.storage_limit_bytes, storage_used_bytes: u.storage_used_bytes },
        }
    }
}

// ── hashing ─────────────────────────────────────────────────────────────

pub(crate) fn hash_auth_key(auth_key: &[u8], salt: &[u8]) -> Option<[u8; 32]> {
    let params = Params::new(AUTH_MEM_KIB, AUTH_OPS, 1, Some(32)).ok()?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(auth_key, salt, &mut out)
        .ok()?;
    Some(out)
}

/// Salt shown for emails that have no account, so `prelogin` looks the same
/// for everyone. Stable per email, unguessable without the server secret.
fn fake_kdf_salt(secret: &[u8], email: &str) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("hmac takes any key length");
    mac.update(b"prelogin-salt:");
    mac.update(email.as_bytes());
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&mac.finalize().into_bytes()[..16]);
    salt
}

fn valid_kdf(opslimit: u32, memlimit_kib: u32) -> bool {
    (2..=10).contains(&opslimit) && (32_768..=524_288).contains(&memlimit_kib)
}

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::fill(&mut b[..]);
    b
}

// ── sessions ────────────────────────────────────────────────────────────

pub(crate) fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub(crate) fn session_cookie(token: &str, max_age: i64, secure: bool, domain: &str) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    let domain = if domain.is_empty() { String::new() } else { format!("; Domain={domain}") };
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{domain}{secure}"
    ))
    .expect("cookie is ascii")
}

/// Expires the old host-only Notes cookie, on sign-out.
pub(crate) fn clear_legacy_cookie(secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{LEGACY_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")).expect("cookie is ascii")
}

/// The session token from the shared cookie, or from Notes' old cookie when that is all there is.
pub(crate) fn cookie_token(headers: &HeaderMap) -> Option<&str> {
    named_cookie(headers, COOKIE).or_else(|| named_cookie(headers, LEGACY_COOKIE))
}

fn named_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .find(|t| !t.is_empty() && t.len() <= 128)
}

pub(crate) async fn start_session(db: &PgPool, user_id: Uuid, device: &str) -> Result<String, sqlx::Error> {
    let token = b64_encode(&random_bytes::<32>());
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()").execute(db).await?;
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at, device) VALUES ($1, $2, $3, $4)")
        .bind(token_hash(&token))
        .bind(user_id)
        .bind(Utc::now() + Duration::days(SESSION_DAYS))
        .bind(device)
        .execute(db)
        .await?;
    Ok(token)
}

pub(crate) async fn session_user(state: &AppState, headers: &HeaderMap) -> Result<UserRow, ApiError> {
    let Some(token) = cookie_token(headers) else { return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized")) };
    user_for_token(state, token).await
}

/// The user a session token belongs to, while the session is live.
pub(crate) async fn user_for_token(state: &AppState, token: &str) -> Result<UserRow, ApiError> {
    let unauthorized = ApiError(StatusCode::UNAUTHORIZED, "unauthorized");
    // Note when a device was last used, at most every few minutes so reads stay reads.
    let _ = sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1 AND last_seen_at < now() - interval '5 minutes'")
        .bind(token_hash(token))
        .execute(&state.db)
        .await;
    sqlx::query_as::<_, UserRow>(select_user!(
        "u.id = (SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > now())"
    ))
    .bind(token_hash(token))
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "session lookup failed");
        ApiError::SERVER
    })?
    .ok_or(unauthorized)
    .inspect(|u| crate::observe::identify(u.id))
}

pub(crate) fn with_session(token: &str, state: &AppState, status: StatusCode, me: Me) -> Response {
    let mut res = (status, Json(me)).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, session_cookie(token, SESSION_DAYS * 86_400, state.cookie_secure, &state.cookie_domain));
    res
}

// ── handlers ────────────────────────────────────────────────────────────

pub async fn prelogin(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PreloginRequest>,
) -> Result<Json<Kdf>, ApiError> {
    let ip = client_ip(&headers, peer, state.trust_proxy).to_string();
    if !state.limits.prelogin.allow(&ip) {
        return Err(ApiError::RATE_LIMITED);
    }
    let Some(email) = normalize_email(&req.email) else {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_email"));
    };
    let row: Option<(Vec<u8>, i32, i32)> =
        sqlx::query_as("SELECT kdf_salt, kdf_opslimit, kdf_memlimit_kib FROM users WHERE email = $1")
            .bind(&email)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "prelogin lookup failed");
                ApiError::SERVER
            })?;
    let kdf = match row {
        Some((salt, ops, mem)) => Kdf { salt: b64_encode(&salt), opslimit: ops as u32, memlimit_kib: mem as u32 },
        None => Kdf {
            salt: b64_encode(&fake_kdf_salt(&state.secret, &email)),
            opslimit: DEFAULT_OPS,
            memlimit_kib: DEFAULT_MEM_KIB,
        },
    };
    Ok(Json(kdf))
}

pub async fn signup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SignupRequest>,
) -> Result<Response, ApiError> {
    let ip = client_ip(&headers, peer, state.trust_proxy).to_string();
    if !state.limits.signup.allow(&ip) {
        return Err(ApiError::RATE_LIMITED);
    }
    let bad = |code| ApiError(StatusCode::BAD_REQUEST, code);
    let email = normalize_email(&req.email).ok_or(bad("invalid_email"))?;
    let auth_key = b64_decode(&req.auth_key, 32..=32).ok_or(bad("invalid_request"))?;
    let kdf_salt = b64_decode(&req.kdf.salt, 16..=16).ok_or(bad("invalid_request"))?;
    if !valid_kdf(req.kdf.opslimit, req.kdf.memlimit_kib) {
        return Err(bad("invalid_kdf"));
    }
    let wrapped = |s: &str| b64_decode(s, WRAPPED_KEY_LEN..=WRAPPED_KEY_LEN).ok_or(bad("invalid_request"));
    let wrapped_account_key = wrapped(&req.keys.wrapped_account_key)?;
    let recovery_wrapped_account_key = wrapped(&req.keys.recovery_wrapped_account_key)?;
    let wrapped_private_key = wrapped(&req.keys.wrapped_private_key)?;
    let public_key = b64_decode(&req.keys.public_key, 32..=32).ok_or(bad("invalid_request"))?;
    let recovery_auth = b64_decode(&req.keys.recovery_auth_key, 32..=32).ok_or(bad("invalid_request"))?;

    let (auth_salt, auth_hash) = new_auth_hash(auth_key).await?;
    let (recovery_salt, recovery_hash) = new_auth_hash(recovery_auth).await?;

    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO users (id, email, auth_salt, auth_hash, kdf_salt, kdf_opslimit, kdf_memlimit_kib,
                            wrapped_account_key, recovery_wrapped_account_key, public_key, wrapped_private_key,
                            email_verified_at, recovery_auth_salt, recovery_auth_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(id)
    .bind(&email)
    .bind(&auth_salt[..])
    .bind(&auth_hash[..])
    .bind(&kdf_salt)
    .bind(req.kdf.opslimit as i32)
    .bind(req.kdf.memlimit_kib as i32)
    .bind(&wrapped_account_key)
    .bind(&recovery_wrapped_account_key)
    .bind(&public_key)
    .bind(&wrapped_private_key)
    .bind((!state.require_verification).then(Utc::now))
    .bind(&recovery_salt[..])
    .bind(&recovery_hash[..])
    .execute(&state.db)
    .await;
    match inserted {
        Ok(_) => {}
        Err(e) if e.as_database_error().is_some_and(|d| d.is_unique_violation()) => {
            return Err(ApiError(StatusCode::CONFLICT, "email_taken"));
        }
        Err(e) => {
            tracing::error!(error = %e, "signup insert failed");
            return Err(ApiError::SERVER);
        }
    }

    let token = start_session(&state.db, id, &crate::util::device_label(&headers)).await.map_err(|e| {
        tracing::error!(error = %e, "session insert failed");
        ApiError::SERVER
    })?;
    if state.require_verification {
        // A failure here isn't fatal: the account exists and they can ask for another email.
        if let Err(e) = send_verification(&state, crate::internal::app_url(&state, &headers), id, &email).await {
            tracing::error!(user = %id, error = ?e, "verification email failed");
        }
    }
    let user = sqlx::query_as::<_, UserRow>(select_user!("u.id = $1"))
        .bind(id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "signup reload failed");
            ApiError::SERVER
        })?;
    tracing::info!(user = %id, "account created");
    Ok(with_session(&token, &state, StatusCode::CREATED, user.into()))
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let ip = client_ip(&headers, peer, state.trust_proxy).to_string();
    let invalid = ApiError(StatusCode::UNAUTHORIZED, "invalid_credentials");
    let email = normalize_email(&req.email).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_email"))?;
    if !state.limits.login_ip.allow(&ip) || !state.limits.login_email.allow(&email) {
        return Err(ApiError::RATE_LIMITED);
    }
    let auth_key = b64_decode(&req.auth_key, 32..=32).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;

    let user = sqlx::query_as::<_, UserRow>(select_user!("u.email = $1"))
        .bind(&email)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "login lookup failed");
            ApiError::SERVER
        })?;

    // Unknown emails still pay for one Argon2 run, so timing doesn't tell
    // an attacker which emails have accounts.
    let (salt, expected) = match &user {
        Some(u) => (u.auth_salt.clone(), u.auth_hash.clone()),
        None => (state.dummy_auth.0.to_vec(), state.dummy_auth.1.to_vec()),
    };
    let actual = tokio::task::spawn_blocking(move || hash_auth_key(&auth_key, &salt))
        .await
        .ok()
        .flatten()
        .ok_or(ApiError::SERVER)?;
    let matches = ct_eq(&actual, &expected);
    let Some(user) = user.filter(|_| matches) else { return Err(invalid) };

    let token = start_session(&state.db, user.id, &crate::util::device_label(&headers)).await.map_err(|e| {
        tracing::error!(error = %e, "session insert failed");
        ApiError::SERVER
    })?;
    tracing::info!(user = %user.id, "login");
    Ok(with_session(&token, &state, StatusCode::OK, user.into()))
}

pub async fn me(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Me>, ApiError> {
    Ok(Json(session_user(&state, &headers).await?.into()))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_token(&headers) {
        if let Err(e) = sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash(token))
            .execute(&state.db)
            .await
        {
            tracing::error!(error = %e, "logout failed");
        }
    }
    let mut res = Json(Done { ok: true }).into_response();
    res.headers_mut().insert(header::SET_COOKIE, session_cookie("", 0, state.cookie_secure, &state.cookie_domain));
    res.headers_mut().append(header::SET_COOKIE, clear_legacy_cookie(state.cookie_secure));
    res
}


/// Issue a fresh verification link (older ones stop working) and email it.
/// The email goes out in the background so a slow SMTP server can't stall the request.
async fn send_verification(state: &AppState, app_url: &str, user_id: Uuid, email: &str) -> Result<(), ApiError> {
    let token = b64_encode(&random_bytes::<32>());
    let mut tx = state.db.begin().await.map_err(db_error)?;
    sqlx::query("DELETE FROM email_verifications WHERE user_id = $1 OR expires_at < now()")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("INSERT INTO email_verifications (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(token_hash(&token))
        .bind(user_id)
        .bind(Utc::now() + Duration::hours(VERIFY_HOURS))
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;

    // The token travels in the fragment, so it never reaches a server log or a Referer header.
    let link = format!("{app_url}/verify#token={token}");
    let (subject, body) = verification_email(&link);
    let (mail, to) = (state.mail.clone(), email.to_owned());
    tokio::spawn(async move {
        if let Err(e) = mail.send(&to, subject, body).await {
            tracing::error!(error = ?e, "sending verification email failed");
        }
    });
    Ok(())
}

pub(crate) fn db_error(e: sqlx::Error) -> ApiError {
    tracing::error!(error = %e, "database error");
    ApiError::SERVER
}

pub async fn verify_email(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<Done>, ApiError> {
    let ip = client_ip(&headers, peer, state.trust_proxy).to_string();
    if !state.limits.verify.allow(&ip) {
        return Err(ApiError::RATE_LIMITED);
    }
    let invalid = ApiError(StatusCode::BAD_REQUEST, "invalid_token");
    let token = req.token.trim();
    if token.is_empty() || token.len() > 128 {
        return Err(invalid);
    }
    let mut tx = state.db.begin().await.map_err(db_error)?;
    // Single use: the token is consumed even if the account is already verified.
    let user_id: Option<Uuid> =
        sqlx::query_scalar("DELETE FROM email_verifications WHERE token_hash = $1 AND expires_at > now() RETURNING user_id")
            .bind(token_hash(token))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
    let Some(user_id) = user_id else { return Err(invalid) };
    sqlx::query("UPDATE users SET email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    sqlx::query("DELETE FROM email_verifications WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    tracing::info!(user = %user_id, "email verified");
    Ok(Json(Done { ok: true }))
}

pub async fn resend_verification(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Done>, ApiError> {
    let user = session_user(&state, &headers).await?;
    if user.email_verified_at.is_some() || !state.require_verification {
        return Ok(Json(Done { ok: true }));
    }
    if !state.limits.resend.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    send_verification(&state, crate::internal::app_url(&state, &headers), user.id, &user.email).await?;
    Ok(Json(Done { ok: true }))
}

/// Remove accounts that never verified their address. Their keys were never
/// used for anything: unverified accounts can't store data.
pub async fn delete_stale_unverified(db: &PgPool) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM users WHERE email_verified_at IS NULL AND created_at < now() - interval '7 days'")
        .execute(db)
        .await
        .map(|r| r.rows_affected())
}

/// A fresh salt and the Argon2id hash of `key` under it, as stored for logins and recovery.
pub(crate) async fn new_auth_hash(key: Vec<u8>) -> Result<([u8; 16], [u8; 32]), ApiError> {
    let salt = random_bytes::<16>();
    let hash = tokio::task::spawn_blocking(move || hash_auth_key(&key, &salt))
        .await
        .ok()
        .flatten()
        .ok_or(ApiError::SERVER)?;
    Ok((salt, hash))
}

/// Whether `key` hashes to `expected` under `salt`, without leaking where they differ.
pub(crate) async fn argon_matches(key: Vec<u8>, salt: Vec<u8>, expected: Vec<u8>) -> Result<bool, ApiError> {
    let actual = tokio::task::spawn_blocking(move || hash_auth_key(&key, &salt))
        .await
        .ok()
        .flatten()
        .ok_or(ApiError::SERVER)?;
    Ok(ct_eq(&actual, &expected))
}

pub(crate) async fn load_user(db: &PgPool, id: Uuid) -> Result<UserRow, ApiError> {
    sqlx::query_as::<_, UserRow>(select_user!("u.id = $1"))
        .bind(id)
        .fetch_one(db)
        .await
        .map_err(db_error)
}

/// A key-derivation setup from the browser, checked and decoded: (salt, opslimit, memlimit_kib).
pub(crate) fn parse_kdf(kdf: &Kdf) -> Option<(Vec<u8>, i32, i32)> {
    let salt = b64_decode(&kdf.salt, 16..=16)?;
    valid_kdf(kdf.opslimit, kdf.memlimit_kib).then_some((salt, kdf.opslimit as i32, kdf.memlimit_kib as i32))
}

/// A wrapped key from the browser, checked for the exact size the cipher produces.
pub(crate) fn parse_wrapped(text: &str) -> Option<Vec<u8>> {
    b64_decode(text, WRAPPED_KEY_LEN..=WRAPPED_KEY_LEN)
}

/// Email the account owner about a security-relevant change, in the background.
pub(crate) fn notify(state: &AppState, email: &str, what: &str) {
    let (subject, body) = crate::mail::security_notice_email(what);
    let (mail, to) = (state.mail.clone(), email.to_owned());
    tokio::spawn(async move {
        if let Err(e) = mail.send(&to, subject, body).await {
            tracing::error!(error = ?e, "sending security notice failed");
        }
    });
}

/// Salt and hash used to burn the same time when the email is unknown.
pub fn make_dummy_auth() -> ([u8; 16], [u8; 32]) {
    let salt = random_bytes::<16>();
    let hash = hash_auth_key(&random_bytes::<32>(), &salt).expect("argon2 params are valid");
    (salt, hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_bounds() {
        assert!(valid_kdf(DEFAULT_OPS, DEFAULT_MEM_KIB));
        assert!(!valid_kdf(1, DEFAULT_MEM_KIB));
        assert!(!valid_kdf(3, 1024));
        assert!(!valid_kdf(3, 4_000_000));
    }

    #[test]
    fn fake_salt_is_stable_and_secret_dependent() {
        let a = fake_kdf_salt(b"secret-one", "ada@example.com");
        assert_eq!(a, fake_kdf_salt(b"secret-one", "ada@example.com"));
        assert_ne!(a, fake_kdf_salt(b"secret-one", "bob@example.com"));
        assert_ne!(a, fake_kdf_salt(b"secret-two", "ada@example.com"));
    }

    #[test]
    fn auth_hash_depends_on_key_and_salt() {
        let h = hash_auth_key(&[1u8; 32], &[9u8; 16]).unwrap();
        assert_eq!(h, hash_auth_key(&[1u8; 32], &[9u8; 16]).unwrap());
        assert_ne!(h, hash_auth_key(&[2u8; 32], &[9u8; 16]).unwrap());
        assert_ne!(h, hash_auth_key(&[1u8; 32], &[8u8; 16]).unwrap());
    }

    #[test]
    fn session_cookie_flags() {
        let c = session_cookie("tok", 100, true, "prefill.here");
        let c = c.to_str().unwrap();
        for flag in ["prefill_session=tok", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=100", "Secure", "Domain=prefill.here"] {
            assert!(c.contains(flag), "{c} is missing {flag}");
        }
        assert!(!session_cookie("tok", 100, false, "").to_str().unwrap().contains("Secure"));
        // no domain: a host-only cookie
        assert!(!session_cookie("tok", 100, true, "").to_str().unwrap().contains("Domain"));
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("theme=dark; prefill_session=abc123; other=1"));
        assert_eq!(cookie_token(&h), Some("abc123"));
        // the shared cookie wins over an older Notes-only one
        h.insert(header::COOKIE, HeaderValue::from_static("session=old; prefill_session=new"));
        assert_eq!(cookie_token(&h), Some("new"));
        // the older Notes-only cookie still works until it expires
        h.insert(header::COOKIE, HeaderValue::from_static("theme=dark; session=abc123; other=1"));
        assert_eq!(cookie_token(&h), Some("abc123"));
        h.insert(header::COOKIE, HeaderValue::from_static("sessionx=abc; other=1"));
        assert_eq!(cookie_token(&h), None);
        h.insert(header::COOKIE, HeaderValue::from_static("session="));
        assert_eq!(cookie_token(&h), None);
    }
}
