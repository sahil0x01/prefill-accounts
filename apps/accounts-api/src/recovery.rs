//! Getting back in with the recovery key after forgetting the password.
//!
//! The browser proves it holds the recovery key by sending a value derived from
//! it (never the key). Only then do we hand back the account key wrapped by the
//! recovery key; the browser opens it, makes new password keys and a new
//! recovery key, and sends those to `finish`. Everything fails the same way
//! ("invalid_recovery") whether the email, the key or the account is wrong.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    auth::{self, Kdf},
    util::{b64_decode, b64_encode, client_ip, normalize_email, ApiError},
    AppState,
};

#[derive(Deserialize)]
pub struct StartRequest {
    email: String,
    recovery_auth_key: String,
}

#[derive(Serialize)]
pub struct StartResponse {
    recovery_wrapped_account_key: String,
}

#[derive(Deserialize)]
pub struct FinishRequest {
    email: String,
    recovery_auth_key: String,
    auth_key: String,
    kdf: Kdf,
    wrapped_account_key: String,
    /// The replacement recovery key, so the one just used doesn't stay valid.
    recovery_wrapped_account_key: String,
    new_recovery_auth_key: String,
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    email: String,
    recovery_auth_salt: Option<Vec<u8>>,
    recovery_auth_hash: Option<Vec<u8>>,
    recovery_wrapped_account_key: Vec<u8>,
}

/// Rate-limit, then check the recovery proof. Returns the account only if it matches.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    peer: SocketAddr,
    email: &str,
    recovery_auth_key: &str,
) -> Result<Row, ApiError> {
    let email = normalize_email(email).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_email"))?;
    let ip = client_ip(headers, peer, state.trust_proxy).to_string();
    if !state.limits.recover_ip.allow(&ip) || !state.limits.recover_email.allow(&email) {
        return Err(ApiError::RATE_LIMITED);
    }
    let key = b64_decode(recovery_auth_key, 32..=32).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;

    let row = sqlx::query_as::<_, Row>(
        "SELECT id, email, recovery_auth_salt, recovery_auth_hash, recovery_wrapped_account_key
         FROM users WHERE email = $1",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await
    .map_err(auth::db_error)?;

    // Unknown emails, and accounts with no recovery key set, still pay for one
    // Argon2 run so timing doesn't say which emails exist.
    let (salt, expected) = match &row {
        Some(Row { recovery_auth_salt: Some(s), recovery_auth_hash: Some(h), .. }) => (s.clone(), h.clone()),
        _ => (state.dummy_auth.0.to_vec(), state.dummy_auth.1.to_vec()),
    };
    let matches = auth::argon_matches(key, salt, expected).await?;
    match row {
        Some(row) if matches => Ok(row),
        _ => Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_recovery")),
    }
}

pub async fn start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<StartRequest>,
) -> Result<Json<StartResponse>, ApiError> {
    let row = authorize(&state, &headers, peer, &req.email, &req.recovery_auth_key).await?;
    Ok(Json(StartResponse { recovery_wrapped_account_key: b64_encode(&row.recovery_wrapped_account_key) }))
}

pub async fn finish(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FinishRequest>,
) -> Result<Response, ApiError> {
    let bad = |code| ApiError(StatusCode::BAD_REQUEST, code);
    // Check the shape of everything before spending any hashing on it.
    let new_auth_key = b64_decode(&req.auth_key, 32..=32).ok_or(bad("invalid_request"))?;
    let (kdf_salt, ops, mem) = auth::parse_kdf(&req.kdf).ok_or(bad("invalid_kdf"))?;
    let wrapped = auth::parse_wrapped(&req.wrapped_account_key).ok_or(bad("invalid_request"))?;
    let recovery_wrapped = auth::parse_wrapped(&req.recovery_wrapped_account_key).ok_or(bad("invalid_request"))?;
    let new_recovery_auth = b64_decode(&req.new_recovery_auth_key, 32..=32).ok_or(bad("invalid_request"))?;

    let row = authorize(&state, &headers, peer, &req.email, &req.recovery_auth_key).await?;

    let (auth_salt, auth_hash) = auth::new_auth_hash(new_auth_key).await?;
    let (rec_salt, rec_hash) = auth::new_auth_hash(new_recovery_auth).await?;

    let mut tx = state.db.begin().await.map_err(auth::db_error)?;
    sqlx::query(
        "UPDATE users SET auth_salt = $2, auth_hash = $3, kdf_salt = $4, kdf_opslimit = $5, kdf_memlimit_kib = $6,
                          wrapped_account_key = $7, recovery_wrapped_account_key = $8,
                          recovery_auth_salt = $9, recovery_auth_hash = $10
         WHERE id = $1",
    )
    .bind(row.id)
    .bind(&auth_salt[..])
    .bind(&auth_hash[..])
    .bind(&kdf_salt)
    .bind(ops)
    .bind(mem)
    .bind(&wrapped)
    .bind(&recovery_wrapped)
    .bind(&rec_salt[..])
    .bind(&rec_hash[..])
    .execute(&mut *tx)
    .await
    .map_err(auth::db_error)?;
    // Whoever held the old password or sessions is signed out everywhere.
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(row.id)
        .execute(&mut *tx)
        .await
        .map_err(auth::db_error)?;
    tx.commit().await.map_err(auth::db_error)?;

    let token = auth::start_session(&state.db, row.id, &crate::util::device_label(&headers)).await.map_err(auth::db_error)?;
    let user = auth::load_user(&state.db, row.id).await?;
    tracing::info!(user = %row.id, "account recovered with the recovery key");
    auth::notify(&state, &row.email, "The password for your prefill account was reset with its recovery key");
    Ok(auth::with_session(&token, &state, StatusCode::OK, user.into()))
}
