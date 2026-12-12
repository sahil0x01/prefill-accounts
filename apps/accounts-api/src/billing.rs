//! The prefill plan, through Polar (merchant of record). One subscription unlocks every prefill
//! app. Polar's hosted checkout takes the payment and its customer portal handles card and
//! invoices, so no card detail reaches this server. What the server does: start a checkout, open
//! the portal, switch monthly and yearly, cancel and resume, and listen to Polar's webhook to move
//! the user between rows of the `plans` table. Apps read the result through `/internal/session`.
//!
//! Billing is off until `POLAR_ACCESS_TOKEN` and `POLAR_WEBHOOK_SECRET` are set; the endpoints then
//! answer `501 billing_unavailable` and the apps say paid plans aren't open yet.
//!
//! The plan has two Polar products, named here: `POLAR_PRODUCT_MONTHLY` and `POLAR_PRODUCT_YEARLY`.
//! A trial, if any, is set on those products in Polar. `POLAR_SERVER=sandbox` uses Polar's
//! isolated test environment.
//!
//! Webhooks are checked three ways before anything changes: the signature, the delivery id (each
//! one is applied once, in the same transaction as its effect), and the event time (an older event
//! can't undo a newer one). An event about a subscription that isn't the person's current one can
//! never take their plan away.

use std::collections::HashMap;

use axum::{body::Bytes, extract::State, http::{HeaderMap, StatusCode}, Json};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

use crate::{
    auth,
    util::{ct_eq, ApiError, Done},
    AppState,
};

/// The one paid plan. Its row in `plans` holds the storage limit and the prices shown.
pub const PAID_PLAN: &str = "prefill";

/// Refuse webhook deliveries whose timestamp is further than this from now, to blunt replays.
const TOLERANCE_SECS: i64 = 300;

pub struct Billing {
    token: String,
    webhook_secret: String,
    api: &'static str,
    /// "month" | "year" -> Polar product id
    products: HashMap<&'static str, String>,
    http: reqwest::Client,
}

impl Billing {
    /// None when Polar isn't configured. Half a configuration is an error, so a typo fails at boot.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let (Some(token), Some(webhook_secret)) = (get("POLAR_ACCESS_TOKEN"), get("POLAR_WEBHOOK_SECRET")) else {
            anyhow::ensure!(
                get("POLAR_ACCESS_TOKEN").is_none() && get("POLAR_WEBHOOK_SECRET").is_none(),
                "POLAR_ACCESS_TOKEN and POLAR_WEBHOOK_SECRET must be set together"
            );
            tracing::info!("billing is off (no Polar token)");
            return Ok(None);
        };
        let api = match get("POLAR_SERVER").as_deref() {
            None | Some("production") => "https://api.polar.sh/v1",
            Some("sandbox") => "https://sandbox-api.polar.sh/v1",
            Some(other) => anyhow::bail!("POLAR_SERVER must be `production` or `sandbox`, got {other:?}"),
        };
        let mut products = HashMap::new();
        for (interval, var) in [("month", "POLAR_PRODUCT_MONTHLY"), ("year", "POLAR_PRODUCT_YEARLY")] {
            let id = get(var).ok_or_else(|| anyhow::anyhow!("{var} is required when Polar is configured"))?;
            products.insert(interval, id);
        }
        anyhow::ensure!(products["month"] != products["year"], "POLAR_PRODUCT_MONTHLY and POLAR_PRODUCT_YEARLY must differ");
        tracing::info!(api, "billing is on");
        Ok(Some(Self { token, webhook_secret, api, products, http: reqwest::Client::new() }))
    }

    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        let products = HashMap::from([("month", "prod_month".to_owned()), ("year", "prod_year".to_owned())]);
        Self { token: String::new(), webhook_secret: String::new(), api: "http://127.0.0.1:9", products, http: reqwest::Client::new() }
    }

    /// The interval a Polar product bills at, when it is one of ours.
    fn interval_for_product(&self, product: &str) -> Option<&'static str> {
        self.products.iter().find(|(_, id)| id.as_str() == product).map(|(k, _)| *k)
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, ApiError> {
        let res = self
            .http
            .post(format!("{}{path}", self.api))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, path, "polar request failed");
                ApiError(StatusCode::BAD_GATEWAY, "billing_error")
            })?;
        let status = res.status();
        let out: Value = res.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            tracing::error!(path, %status, error = %out, "polar refused the request");
            return Err(ApiError(StatusCode::BAD_GATEWAY, "billing_error"));
        }
        Ok(out)
    }
}

impl Billing {
    async fn patch(&self, path: &str, body: &Value) -> Result<Value, ApiError> {
        let res = self
            .http
            .patch(format!("{}{path}", self.api))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, path, "polar request failed");
                ApiError(StatusCode::BAD_GATEWAY, "billing_error")
            })?;
        let status = res.status();
        let out: Value = res.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            tracing::error!(path, %status, error = %out, "polar refused the request");
            return Err(ApiError(StatusCode::BAD_GATEWAY, "billing_error"));
        }
        Ok(out)
    }
}

fn unavailable() -> ApiError {
    ApiError(StatusCode::NOT_IMPLEMENTED, "billing_unavailable")
}

#[derive(Serialize)]
pub struct PlanInfo {
    id: String,
    name: String,
    /// True for the paid plan, whatever price it shows (a price may not be set yet).
    paid: bool,
    storage_limit_bytes: i64,
    price_monthly_cents: i32,
    price_yearly_cents: i32,
}

#[derive(Serialize)]
pub struct Current {
    plan_id: String,
    interval: Option<String>,
    status: Option<String>,
    /// RFC 3339.
    renews_at: Option<String>,
    /// The subscription ends at the end of the paid period.
    cancels: bool,
    /// There is a customer to open the portal for (invoices, card).
    can_manage: bool,
    /// A subscription is live, so plan changes go through the portal, not a new checkout.
    subscribed: bool,
    /// What the user stores right now across every app, so an app can say how much to free
    /// before a downgrade.
    storage_used_bytes: i64,
    storage_limit_bytes: i64,
    /// RFC 3339. Set when the plan has ended with more stored than the free plan holds: the day
    /// the files are deleted.
    files_deletion_at: Option<String>,
}

#[derive(Serialize)]
pub struct BillingInfo {
    enabled: bool,
    plans: Vec<PlanInfo>,
    current: Current,
}

pub async fn info(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<BillingInfo>, ApiError> {
    let user = auth::session_user(&state, &headers).await?;
    let plans = sqlx::query_as::<_, (String, String, i64, i32, i32)>(
        "SELECT id, name, storage_limit_bytes, price_monthly_cents, price_yearly_cents FROM plans ORDER BY storage_limit_bytes",
    )
    .fetch_all(&state.db)
    .await
    .map_err(auth::db_error)?
    .into_iter()
    .map(|(id, name, storage_limit_bytes, price_monthly_cents, price_yearly_cents)| PlanInfo { paid: id != "free", id, name, storage_limit_bytes, price_monthly_cents, price_yearly_cents })
    .collect();
    let row = sqlx::query_as::<_, (Option<String>, Option<String>, Option<chrono::DateTime<chrono::Utc>>, bool, Option<String>, Option<String>)>(
        "SELECT plan_interval, billing_status, plan_renews_at, plan_cancels, billing_customer_id, billing_subscription_id FROM users WHERE id = $1",
    )
    .bind(user.id)
    .fetch_one(&state.db)
    .await
    .map_err(auth::db_error)?;
    let (over_since, notices, noticed_at, deleted_at) = sqlx::query_as::<_, (Option<chrono::DateTime<chrono::Utc>>, i16, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>)>(
        "SELECT over_since, over_notices, over_noticed_at, files_deleted_at FROM users WHERE id = $1",
    )
    .bind(user.id)
    .fetch_one(&state.db)
    .await
    .map_err(auth::db_error)?;
    let files_deletion_at = over_since.filter(|_| deleted_at.is_none()).map(|since| crate::lapse::deletion_date(since, notices, noticed_at).to_rfc3339());
    Ok(Json(BillingInfo {
        enabled: state.billing.is_some(),
        plans,
        current: Current {
            plan_id: user.plan_id.clone(),
            interval: row.0,
            status: row.1,
            renews_at: row.2.map(|t| t.to_rfc3339()),
            cancels: row.3,
            can_manage: row.4.is_some() && state.billing.is_some(),
            subscribed: row.5.is_some() && state.billing.is_some(),
            storage_used_bytes: user.storage_used_bytes,
            storage_limit_bytes: user.storage_limit_bytes,
            files_deletion_at,
        },
    }))
}

#[derive(Deserialize)]
pub struct CheckoutRequest {
    interval: String,
}

fn interval_of(text: &str) -> Result<&'static str, ApiError> {
    match text {
        "month" => Ok("month"),
        "year" => Ok("year"),
        _ => Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request")),
    }
}

#[derive(Serialize)]
pub struct Url {
    url: String,
}

pub async fn checkout(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CheckoutRequest>) -> Result<Json<Url>, ApiError> {
    let billing = state.billing.as_ref().ok_or_else(unavailable)?;
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    if user.email_verified_at.is_none() {
        return Err(ApiError(StatusCode::FORBIDDEN, "email_unverified"));
    }
    let interval = interval_of(&req.interval)?;
    let sub: Option<String> = sqlx::query_scalar("SELECT billing_subscription_id FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await
        .map_err(auth::db_error)?;
    // A second checkout would bill twice; switching interval has its own endpoint.
    if sub.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "already_subscribed"));
    }
    // The user's id is Polar's external customer id, and rides along as metadata that Polar copies
    // onto the subscription, so a webhook can always be matched back to the account.
    let session = billing
        .post(
            "/checkouts/",
            &json!({
                "products": [billing.products[interval]],
                "external_customer_id": user.id.to_string(),
                "customer_email": user.email,
                "metadata": { "app_user_id": user.id.to_string() },
                "success_url": format!("{}/?billing=success", crate::internal::app_url(&state, &headers)),
                "return_url": format!("{}/?billing=cancelled", crate::internal::app_url(&state, &headers)),
            }),
        )
        .await?;
    let url = session["url"].as_str().ok_or(ApiError(StatusCode::BAD_GATEWAY, "billing_error"))?;
    Ok(Json(Url { url: url.to_owned() }))
}

pub async fn portal(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Url>, ApiError> {
    let billing = state.billing.as_ref().ok_or_else(unavailable)?;
    let user = auth::session_user(&state, &headers).await?;
    let customer: Option<String> = sqlx::query_scalar("SELECT billing_customer_id FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.db)
        .await
        .map_err(auth::db_error)?;
    if customer.is_none() {
        return Err(ApiError(StatusCode::CONFLICT, "no_subscription"));
    }
    let session = billing
        .post("/customer-sessions/", &json!({ "external_customer_id": user.id.to_string(), "return_url": format!("{}/", crate::internal::app_url(&state, &headers)) }))
        .await?;
    let url = session["customer_portal_url"].as_str().ok_or(ApiError(StatusCode::BAD_GATEWAY, "billing_error"))?;
    Ok(Json(Url { url: url.to_owned() }))
}

/// The user's live subscription id, or 409 when there is none.
async fn live_subscription(state: &AppState, user: Uuid) -> Result<String, ApiError> {
    sqlx::query_scalar::<_, Option<String>>("SELECT billing_subscription_id FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&state.db)
        .await
        .map_err(auth::db_error)?
        .ok_or(ApiError(StatusCode::CONFLICT, "no_subscription"))
}

#[derive(Deserialize)]
pub struct ChangeRequest {
    interval: String,
}

/// Switch a live subscription between monthly and yearly. Polar charges or credits the days left;
/// the change is recorded when its webhook arrives.
pub async fn change(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ChangeRequest>) -> Result<Json<Done>, ApiError> {
    let billing = state.billing.as_ref().ok_or_else(unavailable)?;
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    let interval = interval_of(&req.interval)?;
    let sub = live_subscription(&state, user.id).await?;
    billing
        .patch(&format!("/subscriptions/{sub}"), &json!({ "product_id": billing.products[interval], "proration_behavior": "prorate" }))
        .await?;
    tracing::info!(user = %user.id, interval, "interval change requested");
    Ok(Json(Done { ok: true }))
}

/// End the subscription at the end of the paid period. Always allowed, however much they store:
/// what happens to the files after that is `lapse`'s business.
pub async fn cancel(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Done>, ApiError> {
    let billing = state.billing.as_ref().ok_or_else(unavailable)?;
    let user = auth::session_user(&state, &headers).await?;
    if !state.limits.account.allow(&user.id.to_string()) {
        return Err(ApiError::RATE_LIMITED);
    }
    let sub = live_subscription(&state, user.id).await?;
    billing.patch(&format!("/subscriptions/{sub}"), &json!({ "cancel_at_period_end": true })).await?;
    tracing::info!(user = %user.id, "cancel at period end requested");
    Ok(Json(Done { ok: true }))
}

/// Take back a cancel that hasn't happened yet.
pub async fn resume(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Done>, ApiError> {
    let billing = state.billing.as_ref().ok_or_else(unavailable)?;
    let user = auth::session_user(&state, &headers).await?;
    let sub = live_subscription(&state, user.id).await?;
    billing.patch(&format!("/subscriptions/{sub}"), &json!({ "cancel_at_period_end": false })).await?;
    Ok(Json(Done { ok: true }))
}

/// Before an account is deleted: end its subscription so it isn't billed again.
pub async fn cancel_for_deletion(state: &AppState, user: Uuid) -> Result<(), ApiError> {
    let sub: Option<String> = sqlx::query_scalar("SELECT billing_subscription_id FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&state.db)
        .await
        .map_err(auth::db_error)?;
    let Some(sub) = sub else { return Ok(()) };
    let Some(billing) = state.billing.as_ref() else { return Ok(()) };
    // DELETE revokes the subscription at once in Polar.
    let res = billing
        .http
        .delete(format!("{}/subscriptions/{sub}", billing.api))
        .bearer_auth(&billing.token)
        .send()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "revoking subscription failed");
            ApiError(StatusCode::BAD_GATEWAY, "billing_error")
        })?;
    // Already gone is fine; anything else stops the delete so nobody keeps paying for nothing.
    if !res.status().is_success() && res.status() != StatusCode::NOT_FOUND {
        tracing::error!(status = %res.status(), "polar would not revoke the subscription");
        return Err(ApiError(StatusCode::BAD_GATEWAY, "billing_error"));
    }
    Ok(())
}

/// Verify a Standard Webhooks delivery: `webhook-signature` holds one or more `v1,<base64>` values,
/// each the HMAC-SHA256 of `"{id}.{timestamp}.{body}"`. Polar's secret is a `whsec_…` string whose
/// key bytes are either that whole string (older endpoints) or the base64 after the prefix (newer
/// ones), so both keys are tried.
fn signature_ok(secret: &str, id: &str, timestamp: &str, signatures: &str, body: &[u8], now: i64) -> bool {
    let Ok(ts) = timestamp.parse::<i64>() else { return false };
    if id.is_empty() || (now - ts).abs() > TOLERANCE_SECS {
        return false;
    }
    let mut keys: Vec<Vec<u8>> = vec![secret.as_bytes().to_vec()];
    if let Some(Ok(decoded)) = secret.strip_prefix("whsec_").map(|b| STANDARD.decode(b)) {
        keys.push(decoded);
    }
    keys.iter().any(|key| {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac takes any key length");
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        let want = STANDARD.encode(mac.finalize().into_bytes());
        signatures.split(' ').filter_map(|s| s.strip_prefix("v1,")).any(|s| ct_eq(s.as_bytes(), want.as_bytes()))
    })
}

pub async fn webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Result<Json<Done>, ApiError> {
    let billing = state.billing.as_ref().ok_or_else(unavailable)?;
    let h = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let delivery = h("webhook-id");
    if !signature_ok(&billing.webhook_secret, delivery, h("webhook-timestamp"), h("webhook-signature"), &body, chrono::Utc::now().timestamp()) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_signature"));
    }
    let event: Value = serde_json::from_slice(&body).map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid_request"))?;
    // Event time, in milliseconds, so a late older event can't undo a newer one.
    let at = event["timestamp"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.timestamp_millis())
        .unwrap_or(0);
    let kind = event["type"].as_str().unwrap_or("");
    let subscription_event = matches!(
        kind,
        "subscription.created" | "subscription.active" | "subscription.updated" | "subscription.canceled" | "subscription.uncanceled" | "subscription.past_due" | "subscription.cycled" | "subscription.revoked"
    );
    if kind == "order.refunded" {
        // Access follows the subscription's own status, which Polar changes and reports itself.
        tracing::info!(order = event["data"]["id"].as_str().unwrap_or(""), "order refunded");
    }
    if !subscription_event {
        return Ok(Json(Done { ok: true })); // everything else is acknowledged and ignored
    }
    apply_subscription(&state.db, billing, delivery, kind, &event["data"], at).await?;
    Ok(Json(Done { ok: true }))
}

/// What a subscription's state means for the person's plan.
#[derive(Debug, PartialEq)]
pub(crate) enum Effect {
    /// On the paid plan, billed at this interval.
    Paid(&'static str),
    /// Back on the free plan.
    Free,
    /// Nothing changes (a checkout that isn't paid yet, a product that isn't ours).
    None,
}

/// Paid while active, trialing or past due (a grace period while Polar retries the card). Over
/// once revoked, cancelled, unpaid or expired. A cancel at the end of the period keeps the status
/// `active` until then, so it stays paid. A fresh, unpaid checkout changes nothing yet.
pub(crate) fn effect(status: &str, revoked: bool, interval: Option<&'static str>) -> Effect {
    let paid = !revoked && matches!(status, "active" | "trialing" | "past_due");
    let over = revoked || matches!(status, "canceled" | "unpaid" | "incomplete_expired");
    match (paid, over, interval) {
        (true, _, Some(i)) => Effect::Paid(i),
        (true, _, None) => Effect::None,
        (false, true, _) => Effect::Free,
        _ => Effect::None,
    }
}

/// Apply one subscription event, once. Everything happens in one transaction with the person's
/// row locked, so two deliveries for the same person can't interleave.
pub(crate) async fn apply_subscription(db: &sqlx::PgPool, billing: &Billing, delivery: &str, kind: &str, sub: &Value, at: i64) -> Result<(), ApiError> {
    let mut tx = db.begin().await.map_err(auth::db_error)?;
    let fresh = sqlx::query("INSERT INTO billing_events (id, kind) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING")
        .bind(delivery)
        .bind(kind)
        .execute(&mut *tx)
        .await
        .map_err(auth::db_error)?
        .rows_affected()
        == 1;
    if !fresh {
        tracing::info!(delivery, "webhook delivery already applied");
        return Ok(());
    }
    let customer = sub["customer"]["id"].as_str().or_else(|| sub["customer_id"].as_str()).unwrap_or("");
    let sub_id = sub["id"].as_str().unwrap_or("");
    // Who it belongs to: the id we put in the checkout's metadata, then the external customer id,
    // then a customer we have seen before.
    let from_text = |v: &Value| v.as_str().and_then(|s| s.parse::<Uuid>().ok());
    let mut user = from_text(&sub["metadata"]["app_user_id"]).or_else(|| from_text(&sub["customer"]["external_id"]));
    if user.is_none() && !customer.is_empty() {
        user = sqlx::query_scalar("SELECT id FROM users WHERE billing_customer_id = $1")
            .bind(customer)
            .fetch_optional(&mut *tx)
            .await
            .map_err(auth::db_error)?;
    }
    let Some(user) = user else {
        tracing::warn!(customer, "subscription event for an unknown user");
        tx.commit().await.map_err(auth::db_error)?;
        return Ok(());
    };
    let current: Option<(Option<String>, i64)> =
        sqlx::query_as("SELECT billing_subscription_id, billing_event_at FROM users WHERE id = $1 FOR UPDATE")
            .bind(user)
            .fetch_optional(&mut *tx)
            .await
            .map_err(auth::db_error)?;
    let Some((current_sub, last_at)) = current else {
        tracing::warn!(%user, "subscription event for a deleted user");
        tx.commit().await.map_err(auth::db_error)?;
        return Ok(());
    };
    let status = sub["status"].as_str().unwrap_or("");
    let product = sub["product_id"].as_str().or_else(|| sub["product"]["id"].as_str()).unwrap_or("");
    let interval = billing.interval_for_product(product);
    if interval.is_none() && !product.is_empty() {
        tracing::error!(product, "subscription for a product we don't know");
    }
    let effect = effect(status, kind == "subscription.revoked", interval);
    let skip = if at < last_at {
        Some("older than the last event applied")
    } else if effect == Effect::Free && current_sub.as_deref().is_some_and(|c| c != sub_id) {
        Some("ends a subscription that isn't the current one")
    } else {
        None
    };
    if let Some(why) = skip.filter(|_| effect != Effect::None) {
        tracing::info!(%user, delivery, status, why, "subscription event not applied");
        tx.commit().await.map_err(auth::db_error)?;
        return Ok(());
    }
    let renews = sub["current_period_end"].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|t| t.with_timezone(&chrono::Utc));
    let cancels = sub["cancel_at_period_end"].as_bool().unwrap_or(false);
    let (plan, interval, paid) = match effect {
        Effect::Paid(i) => (PAID_PLAN, Some(i), true),
        Effect::Free => ("free", None, false),
        Effect::None => {
            tx.commit().await.map_err(auth::db_error)?;
            return Ok(());
        }
    };
    sqlx::query(
        "UPDATE users SET plan_id = $2, plan_interval = $3, billing_status = $4, plan_renews_at = $5, plan_cancels = $6,
                          billing_customer_id = COALESCE($7, billing_customer_id),
                          billing_subscription_id = $8, billing_event_at = $9
         WHERE id = $1",
    )
    .bind(user)
    .bind(plan)
    .bind(interval)
    .bind(status)
    .bind(if paid { renews } else { None })
    .bind(paid && cancels)
    .bind((!customer.is_empty()).then_some(customer))
    .bind(if paid { Some(sub_id).filter(|s| !s.is_empty()) } else { None })
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(auth::db_error)?;
    if paid {
        // Paying again stops the countdown to deleting files.
        sqlx::query("UPDATE users SET over_since = NULL, over_notices = 0, over_noticed_at = NULL, files_deleted_at = NULL WHERE id = $1")
            .bind(user)
            .execute(&mut *tx)
            .await
            .map_err(auth::db_error)?;
    }
    tx.commit().await.map_err(auth::db_error)?;
    tracing::info!(%user, plan, status, "subscription event applied");
    Ok(())
}

/// Forget webhook deliveries older than 90 days. Polar stops retrying long before that.
pub async fn prune_events(db: &sqlx::PgPool) -> anyhow::Result<u64> {
    Ok(sqlx::query("DELETE FROM billing_events WHERE received_at < now() - interval '90 days'").execute(db).await?.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(key: &[u8], id: &str, t: i64, body: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
        mac.update(format!("{id}.{t}.").as_bytes());
        mac.update(body);
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn webhook_signatures() {
        let body = br#"{"type":"x"}"#;
        let secret = format!("whsec_{}", STANDARD.encode(b"0123456789abcdef"));
        let t = "1000";
        // newer endpoints: the key is the base64 after the prefix
        let new = sign(b"0123456789abcdef", "msg_1", 1000, body);
        assert!(signature_ok(&secret, "msg_1", t, &new, body, 1100));
        // older endpoints: the key is the whole secret string
        let old = sign(secret.as_bytes(), "msg_1", 1000, body);
        assert!(signature_ok(&secret, "msg_1", t, &old, body, 1100));
        // wrong secret, tampered body, wrong id, stale timestamp, junk
        assert!(!signature_ok("whsec_other", "msg_1", t, &new, body, 1100));
        assert!(!signature_ok(&secret, "msg_1", t, &new, br#"{"type":"y"}"#, 1100));
        assert!(!signature_ok(&secret, "msg_2", t, &new, body, 1100));
        assert!(!signature_ok(&secret, "msg_1", t, &new, body, 1000 + TOLERANCE_SECS + 1));
        assert!(!signature_ok(&secret, "msg_1", t, "", body, 1100));
        assert!(!signature_ok(&secret, "msg_1", "soon", &new, body, 1100));
        // several signatures while rotating: any match counts
        assert!(signature_ok(&secret, "msg_1", t, &format!("v1,AAAA {new}"), body, 1100));
    }
}
