//! Changes a signed-in user makes to their own keys. Both ask for the current
//! password again (as the auth key the browser derives from it), so a stolen
//! session alone can't lock the owner out or swap their recovery key.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use uuid::Uuid;
use serde::Deserialize;

use crate::{
    auth::{self, token_hash, Kdf},
    util::{b64_decode, b64_encode, client_ip, normalize_email, ApiError, Done},
    AppState,
};

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    current_auth_key: String,
    auth_key: String,
    kdf: Kdf,
    wrapped_account_key: String,
}

#[derive(Deserialize)]
pub struct RotateRecoveryKeyRequest {
    current_auth_key: String,
    recovery_wrapped_account_key: String,
    recovery_auth_key: String,
}

/// Confirm the signed-in user knows their current password.
pub(crate) async fn confirm_password(user: &auth::UserRow, current_auth_key: &str) -> Result<(), ApiError> {
    let key = b64_decode(current_auth_key, 32..=32).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if auth::argon_matches(key, user.auth_salt.clone(), user.auth_hash.clone()).await? {
        Ok(())
    } else {
        Err(ApiError(StatusCode::UNAUTHORIZED, "invalid_credentials"))
    }
}

pub async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<Done>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    let bad = |code| ApiError(StatusCode::BAD_REQUEST, code);
    let new_auth_key = b64_decode(&req.auth_key, 32..=32).ok_or(bad("invalid_request"))?;
    let (kdf_salt, ops, mem) = auth::parse_kdf(&req.kdf).ok_or(bad("invalid_kdf"))?;
    let wrapped = auth::parse_wrapped(&req.wrapped_account_key).ok_or(bad("invalid_request"))?;
    confirm_password(&user, &req.current_auth_key).await?;

    let (auth_salt, auth_hash) = auth::new_auth_hash(new_auth_key).await?;
    let keep = auth::cookie_token(&headers).map(token_hash).ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;

    let mut tx = state.db.begin().await.map_err(auth::db_error)?;
    sqlx::query(
        "UPDATE users SET auth_salt = $2, auth_hash = $3, kdf_salt = $4, kdf_opslimit = $5,
                          kdf_memlimit_kib = $6, wrapped_account_key = $7
         WHERE id = $1",
    )
    .bind(user.id)
    .bind(&auth_salt[..])
    .bind(&auth_hash[..])
    .bind(&kdf_salt)
    .bind(ops)
    .bind(mem)
    .bind(&wrapped)
    .execute(&mut *tx)
    .await
    .map_err(auth::db_error)?;
    // Every other device has to log in again with the new password.
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user.id)
        .bind(&keep)
        .execute(&mut *tx)
        .await
        .map_err(auth::db_error)?;
    tx.commit().await.map_err(auth::db_error)?;

    tracing::info!(user = %user.id, "password changed");
    auth::notify(&state, &user.email, "The password for your prefill account was changed");
    Ok(Json(Done { ok: true }))
}

pub async fn rotate_recovery_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RotateRecoveryKeyRequest>,
) -> Result<Json<Done>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    let bad = |code| ApiError(StatusCode::BAD_REQUEST, code);
    let wrapped = auth::parse_wrapped(&req.recovery_wrapped_account_key).ok_or(bad("invalid_request"))?;
    let recovery_auth = b64_decode(&req.recovery_auth_key, 32..=32).ok_or(bad("invalid_request"))?;
    confirm_password(&user, &req.current_auth_key).await?;

    let (salt, hash) = auth::new_auth_hash(recovery_auth).await?;
    sqlx::query(
        "UPDATE users SET recovery_wrapped_account_key = $2, recovery_auth_salt = $3, recovery_auth_hash = $4
         WHERE id = $1",
    )
    .bind(user.id)
    .bind(&wrapped)
    .bind(&salt[..])
    .bind(&hash[..])
    .execute(&state.db)
    .await
    .map_err(auth::db_error)?;

    tracing::info!(user = %user.id, "recovery key replaced");
    auth::notify(&state, &user.email, "The recovery key for your prefill account was replaced");
    Ok(Json(Done { ok: true }))
}

#[derive(Deserialize)]
pub struct DeleteAccountRequest {
    current_auth_key: String,
}

/// Delete the account and everything in it, in every product. Asks for the password again,
/// and relies on the foreign keys to remove sessions and pending emails with the user.
pub async fn delete_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeleteAccountRequest>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    confirm_password(&user, &req.current_auth_key).await?;
    // End the subscription and have every product delete its part first, so nobody is billed
    // for an account that no longer exists and nothing is left behind.
    crate::billing::cancel_for_deletion(&state, user.id).await?;
    crate::internal::purge_everywhere(&state, user.id).await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user.id)
        .execute(&state.db)
        .await
        .map_err(auth::db_error)?;
    tracing::info!(user = %user.id, "account deleted");
    auth::notify(&state, &user.email, "Your prefill account and everything in it, in every prefill app, were deleted");
    let mut res = Json(Done { ok: true }).into_response();
    res.headers_mut().insert(axum::http::header::SET_COOKIE, auth::session_cookie("", 0, state.cookie_secure, &state.cookie_domain));
    res.headers_mut().append(axum::http::header::SET_COOKIE, auth::clear_legacy_cookie(state.cookie_secure));
    Ok(res)
}

// ── signed-in devices

#[derive(Serialize)]
pub struct SessionInfo {
    id: Uuid,
    device: String,
    created_at: String,
    last_seen_at: String,
    /// The device making this request.
    current: bool,
}

pub async fn list_sessions(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Vec<SessionInfo>>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    let mine = auth::cookie_token(&headers).map(token_hash);
    let rows = sqlx::query_as::<_, (Uuid, String, DateTime<Utc>, DateTime<Utc>, Vec<u8>)>(
        "SELECT id, device, created_at, last_seen_at, token_hash FROM sessions
         WHERE user_id = $1 AND expires_at > now() ORDER BY last_seen_at DESC",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await
    .map_err(auth::db_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|(id, device, created, seen, hash)| SessionInfo {
                id,
                device,
                created_at: created.to_rfc3339(),
                last_seen_at: seen.to_rfc3339(),
                current: mine.as_deref() == Some(hash.as_slice()),
            })
            .collect(),
    ))
}

/// Sign one device out. Only the owner's own sessions can be named.
pub async fn revoke_session(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<Uuid>) -> Result<Json<Done>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user.id)
        .execute(&state.db)
        .await
        .map_err(auth::db_error)?;
    Ok(Json(Done { ok: true }))
}

/// Sign out everywhere except here.
pub async fn revoke_other_sessions(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Done>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    let keep = auth::cookie_token(&headers).map(token_hash).ok_or(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user.id)
        .bind(&keep)
        .execute(&state.db)
        .await
        .map_err(auth::db_error)?;
    tracing::info!(user = %user.id, "other sessions signed out");
    Ok(Json(Done { ok: true }))
}

// ── changing the email address

#[derive(Deserialize)]
pub struct ChangeEmailRequest {
    current_auth_key: String,
    new_email: String,
}

#[derive(Deserialize)]
pub struct TokenRequest {
    token: String,
}

const EMAIL_CHANGE_HOURS: i64 = 24;

/// Ask to change the address. The new one has to prove it is theirs by opening a link, so a typo
/// or someone else's address can never take the account over; until then nothing changes. Asks for
/// the password again, and tells the old address.
pub async fn start_email_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangeEmailRequest>,
) -> Result<Json<Done>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    let new = normalize_email(&req.new_email).ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid_email"))?;
    if new == user.email {
        return Err(ApiError(StatusCode::BAD_REQUEST, "same_email"));
    }
    confirm_password(&user, &req.current_auth_key).await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
        .bind(&new)
        .fetch_one(&state.db)
        .await
        .map_err(auth::db_error)?;
    if taken {
        return Err(ApiError(StatusCode::CONFLICT, "email_taken"));
    }

    // Self-hosted without mail: there is no way to prove the address, so the password is the proof.
    if !state.require_verification {
        apply_email_change(&state, user.id, &new).await?;
        auth::notify(&state, &user.email, &format!("The email address for your prefill account was changed to {new}"));
        return Ok(Json(Done { ok: true }));
    }

    let token = b64_encode(&crate::auth::random_bytes::<32>());
    sqlx::query(
        "INSERT INTO email_changes (user_id, new_email, token_hash, expires_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id) DO UPDATE SET new_email = $2, token_hash = $3, expires_at = $4",
    )
    .bind(user.id)
    .bind(&new)
    .bind(token_hash(&token))
    .bind(Utc::now() + Duration::hours(EMAIL_CHANGE_HOURS))
    .execute(&state.db)
    .await
    .map_err(auth::db_error)?;

    // The token travels in the fragment, so it never reaches a server log or a Referer header.
    let link = format!("{}/confirm-email#token={token}", crate::internal::app_url(&state, &headers));
    let (subject, body) = crate::mail::email_change_email(&link);
    let (mail, to) = (state.mail.clone(), new.clone());
    tokio::spawn(async move {
        if let Err(e) = mail.send(&to, subject, body).await {
            tracing::error!(error = ?e, "sending email-change confirmation failed");
        }
    });
    auth::notify(&state, &user.email, &format!("A change of your prefill email address to {new} was requested. It only happens if that address confirms it"));
    tracing::info!(user = %user.id, "email change requested");
    Ok(Json(Done { ok: true }))
}

async fn apply_email_change(state: &AppState, user: Uuid, new: &str) -> Result<(), ApiError> {
    sqlx::query("UPDATE users SET email = $2, email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1")
        .bind(user)
        .bind(new)
        .execute(&state.db)
        .await
        .map_err(|e| match e.as_database_error() {
            Some(d) if d.is_unique_violation() => ApiError(StatusCode::CONFLICT, "email_taken"),
            _ => auth::db_error(e),
        })?;
    Ok(())
}

/// The link from the email. Works without a session, so it can be opened on any device.
pub async fn confirm_email_change(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TokenRequest>,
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
    // Single use: consumed here whether or not the change then goes through.
    let row: Option<(Uuid, String)> =
        sqlx::query_as("DELETE FROM email_changes WHERE token_hash = $1 AND expires_at > now() RETURNING user_id, new_email")
            .bind(token_hash(token))
            .fetch_optional(&state.db)
            .await
            .map_err(auth::db_error)?;
    let Some((user_id, new)) = row else { return Err(invalid) };
    let old: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await
        .map_err(auth::db_error)?;
    apply_email_change(&state, user_id, &new).await?;
    tracing::info!(user = %user_id, "email changed");
    auth::notify(&state, &old, &format!("The email address for your prefill account was changed to {new}"));
    Ok(Json(Done { ok: true }))
}
