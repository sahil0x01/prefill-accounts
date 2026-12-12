//! Tests against a real Postgres, for the parts where getting it wrong costs money or data:
//! shared storage limits and billing webhooks. They run when `TEST_DATABASE_URL` is set and are
//! skipped otherwise. Each test gets a schema of its own.

use std::sync::{Arc, Mutex};

use chrono::{Duration, Utc};
use serde_json::json;
use sqlx::{postgres::{PgConnectOptions, PgPoolOptions}, PgPool};
use uuid::Uuid;

use crate::{billing, internal, lapse};

async fn db() -> Option<PgPool> {
    let url = std::env::var("TEST_DATABASE_URL").ok().filter(|v| !v.is_empty())?;
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let options = url.parse::<PgConnectOptions>().unwrap().options([("search_path", schema.as_str())]);
    let pool = PgPoolOptions::new().max_connections(20).connect_with(options).await.unwrap();
    crate::ensure_schema(&pool, &schema).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    Some(pool)
}

macro_rules! db_or_skip {
    () => {
        match db().await {
            Some(db) => db,
            None => {
                eprintln!("TEST_DATABASE_URL not set; skipped");
                return;
            }
        }
    };
}

async fn user(db: &PgPool, verified: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, auth_salt, auth_hash, kdf_salt, kdf_opslimit, kdf_memlimit_kib,
                            wrapped_account_key, recovery_wrapped_account_key, public_key, wrapped_private_key, email_verified_at)
         VALUES ($1, $2, '\\x00', '\\x00', '\\x00', 3, 65536, '\\x00', '\\x00', '\\x00', '\\x00', CASE WHEN $3 THEN now() END)",
    )
    .bind(id)
    .bind(format!("{id}@example.com"))
    .bind(verified)
    .execute(db)
    .await
    .unwrap();
    id
}

fn state(db: PgPool, apps: &str) -> crate::AppState {
    crate::AppState {
        db,
        limits: Arc::new(crate::Limits::new()),
        trust_proxy: false,
        cookie_secure: false,
        cookie_domain: "".into(),
        secret: b"x".repeat(32).into(),
        dummy_auth: Arc::new(crate::auth::make_dummy_auth()),
        require_verification: true,
        mail: Arc::new(crate::mail::Mailer::Log),
        apps: internal::parse_apps(apps).unwrap().into(),
        internal_token: "s".repeat(32).into(),
        http: reqwest::Client::new(),
        billing: None,
    }
}

const MB: i64 = 1024 * 1024;

async fn total(db: &PgPool, u: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(sum(bytes), 0)::BIGINT FROM storage_usage WHERE user_id = $1").bind(u).fetch_one(db).await.unwrap()
}

async fn plan(db: &PgPool, u: Uuid) -> (String, Option<String>, Option<String>) {
    sqlx::query_as("SELECT plan_id, plan_interval, billing_subscription_id FROM users WHERE id = $1").bind(u).fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn limit_covers_every_app_together() {
    let db = db_or_skip!();
    let u = user(&db, true).await;
    // free plan: 100 MB across all apps
    internal::adjust_usage(&db, u, "notes", 60 * MB, Uuid::new_v4()).await.unwrap();
    let out = internal::adjust_usage(&db, u, "journal", 40 * MB, Uuid::new_v4()).await.unwrap();
    assert_eq!(out.used, 100 * MB);
    let err = internal::adjust_usage(&db, u, "tasks", 1, Uuid::new_v4()).await.unwrap_err();
    assert_eq!(err.1, "storage_full");
    // freeing space in one app makes room in another
    internal::adjust_usage(&db, u, "notes", -10 * MB, Uuid::new_v4()).await.unwrap();
    internal::adjust_usage(&db, u, "tasks", 10 * MB, Uuid::new_v4()).await.unwrap();
    assert_eq!(total(&db, u).await, 100 * MB);
}

#[tokio::test]
async fn concurrent_reservations_never_pass_the_limit() {
    let db = db_or_skip!();
    let u = user(&db, true).await;
    // 50 writes of 3 MB from three apps at once; only 33 fit in 100 MB
    let mut tasks = Vec::new();
    for i in 0..50 {
        let db = db.clone();
        let app = ["notes", "journal", "tasks"][i % 3];
        tasks.push(tokio::spawn(async move { internal::adjust_usage(&db, u, app, 3 * MB, Uuid::new_v4()).await.is_ok() }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += t.await.unwrap() as i64;
    }
    assert_eq!(ok, 33);
    assert_eq!(total(&db, u).await, 99 * MB);
}

#[tokio::test]
async fn a_retried_change_counts_once() {
    let db = db_or_skip!();
    let u = user(&db, true).await;
    let op = Uuid::new_v4();
    internal::adjust_usage(&db, u, "notes", 5 * MB, op).await.unwrap();
    let again = internal::adjust_usage(&db, u, "notes", 5 * MB, op).await.unwrap();
    assert_eq!(again.used, 5 * MB);
    // concurrent retries of one change
    let op = Uuid::new_v4();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let db = db.clone();
        tasks.push(tokio::spawn(async move { internal::adjust_usage(&db, u, "notes", MB, op).await.unwrap() }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(total(&db, u).await, 6 * MB);
}

#[tokio::test]
async fn unverified_accounts_cannot_store() {
    let db = db_or_skip!();
    let u = user(&db, false).await;
    assert_eq!(internal::adjust_usage(&db, u, "notes", 1, Uuid::new_v4()).await.unwrap_err().1, "email_unverified");
    // giving back is still fine
    internal::adjust_usage(&db, u, "notes", -1, Uuid::new_v4()).await.unwrap();
    assert_eq!(internal::adjust_usage(&db, Uuid::new_v4(), "notes", 1, Uuid::new_v4()).await.unwrap_err().1, "no_user");
}

fn sub(id: &str, user: Uuid, status: &str, product: &str) -> serde_json::Value {
    json!({
        "id": id, "status": status, "product_id": product,
        "customer": { "id": "cus_1", "external_id": user.to_string() },
        "metadata": { "app_user_id": user.to_string() },
        "current_period_end": "2027-01-11T00:00:00Z", "cancel_at_period_end": false
    })
}

#[tokio::test]
async fn webhook_lifecycle_duplicates_and_order() {
    let db = db_or_skip!();
    let b = billing::Billing::for_tests();
    let u = user(&db, true).await;

    // a fresh, unpaid checkout changes nothing
    billing::apply_subscription(&db, &b, "evt_0", "subscription.created", &sub("sub_1", u, "incomplete", "prod_month"), 1000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "free");
    // a trial unlocks the plan
    billing::apply_subscription(&db, &b, "evt_1", "subscription.created", &sub("sub_1", u, "trialing", "prod_month"), 2000).await.unwrap();
    assert_eq!(plan(&db, u).await, ("prefill".into(), Some("month".into()), Some("sub_1".into())));
    // switching to yearly
    billing::apply_subscription(&db, &b, "evt_2", "subscription.updated", &sub("sub_1", u, "active", "prod_year"), 3000).await.unwrap();
    assert_eq!(plan(&db, u).await.1.as_deref(), Some("year"));
    // an older event arriving late can't undo the newer one
    billing::apply_subscription(&db, &b, "evt_late", "subscription.updated", &sub("sub_1", u, "active", "prod_month"), 2500).await.unwrap();
    assert_eq!(plan(&db, u).await.1.as_deref(), Some("year"));
    // past due keeps the plan while Polar retries the card
    billing::apply_subscription(&db, &b, "evt_3", "subscription.past_due", &sub("sub_1", u, "past_due", "prod_year"), 4000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "prefill");
    // revoked: back to free
    billing::apply_subscription(&db, &b, "evt_4", "subscription.revoked", &sub("sub_1", u, "canceled", "prod_year"), 5000).await.unwrap();
    assert_eq!(plan(&db, u).await, ("free".into(), None, None));
    // the same delivery again does nothing, even though it would now look newer
    billing::apply_subscription(&db, &b, "evt_2", "subscription.updated", &sub("sub_1", u, "active", "prod_year"), 9000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "free");
    // a stale "active" for the old subscription after its revoke changes nothing
    billing::apply_subscription(&db, &b, "evt_old", "subscription.active", &sub("sub_1", u, "active", "prod_year"), 4500).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "free");
    // a new subscription later
    billing::apply_subscription(&db, &b, "evt_5", "subscription.active", &sub("sub_2", u, "active", "prod_month"), 6000).await.unwrap();
    assert_eq!(plan(&db, u).await.2.as_deref(), Some("sub_2"));
    // the end of some other subscription can't take the current one away
    billing::apply_subscription(&db, &b, "evt_6", "subscription.revoked", &sub("sub_1", u, "canceled", "prod_month"), 7000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "prefill");
    // a product that isn't ours changes nothing
    billing::apply_subscription(&db, &b, "evt_7", "subscription.updated", &sub("sub_2", u, "active", "prod_other"), 8000).await.unwrap();
    assert_eq!(plan(&db, u).await.1.as_deref(), Some("month"));
    // each delivery was recorded once
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM billing_events").fetch_one(&db).await.unwrap();
    assert_eq!(n, 10);
}

/// Cancelling from the portal keeps the plan until the paid period ends, taking the cancel back
/// keeps it for good, and only the end of the period (Polar revokes) drops to free.
#[tokio::test]
async fn a_cancelled_subscription_stays_paid_until_its_period_ends() {
    let db = db_or_skip!();
    let b = billing::Billing::for_tests();
    let u = user(&db, true).await;
    let cancels = |db: PgPool| async move {
        sqlx::query_scalar::<_, bool>("SELECT plan_cancels FROM users WHERE id = $1").bind(u).fetch_one(&db).await.unwrap()
    };
    billing::apply_subscription(&db, &b, "c1", "subscription.active", &sub("sub_1", u, "active", "prod_month"), 1000).await.unwrap();
    assert!(!cancels(db.clone()).await);
    // cancel at the end of the period: Polar keeps the status active and sets the flag
    let mut ending = sub("sub_1", u, "active", "prod_month");
    ending["cancel_at_period_end"] = json!(true);
    billing::apply_subscription(&db, &b, "c2", "subscription.canceled", &ending, 2000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "prefill", "still paid until the period ends");
    assert!(cancels(db.clone()).await);
    // taken back
    billing::apply_subscription(&db, &b, "c3", "subscription.uncanceled", &sub("sub_1", u, "active", "prod_month"), 3000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "prefill");
    assert!(!cancels(db.clone()).await);
    // cancelled again, and the period ends
    billing::apply_subscription(&db, &b, "c4", "subscription.canceled", &ending, 4000).await.unwrap();
    billing::apply_subscription(&db, &b, "c5", "subscription.revoked", &sub("sub_1", u, "canceled", "prod_month"), 5000).await.unwrap();
    assert_eq!(plan(&db, u).await, ("free".into(), None, None));
    assert!(!cancels(db.clone()).await);
    // the cancel delivered again late changes nothing
    billing::apply_subscription(&db, &b, "c4", "subscription.canceled", &ending, 4000).await.unwrap();
    billing::apply_subscription(&db, &b, "c6", "subscription.canceled", &ending, 4500).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "free");
}

#[tokio::test]
async fn the_same_delivery_at_once_applies_once() {
    let db = db_or_skip!();
    let u = user(&db, true).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let db = db.clone();
        tasks.push(tokio::spawn(async move {
            billing::apply_subscription(&db, &billing::Billing::for_tests(), "evt_same", "subscription.active", &sub("sub_1", u, "active", "prod_month"), 1000).await
        }));
    }
    for t in tasks {
        // a racing duplicate may fail on the unique id and is retried by Polar; none may apply twice
        let _ = t.await.unwrap();
    }
    assert_eq!(plan(&db, u).await.0, "prefill");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM billing_events").fetch_one(&db).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn over_the_limit_after_a_downgrade() {
    let db = db_or_skip!();
    let b = billing::Billing::for_tests();
    let u = user(&db, true).await;
    billing::apply_subscription(&db, &b, "e1", "subscription.active", &sub("sub_1", u, "active", "prod_month"), 1000).await.unwrap();
    internal::adjust_usage(&db, u, "notes", 300 * MB, Uuid::new_v4()).await.unwrap();
    // the card fails for good: Polar revokes, the plan drops to free with 300 MB stored
    billing::apply_subscription(&db, &b, "e2", "subscription.revoked", &sub("sub_1", u, "canceled", "prod_month"), 2000).await.unwrap();
    assert_eq!(plan(&db, u).await.0, "free");
    // nothing new fits, but nothing is lost and deleting always works
    assert_eq!(internal::adjust_usage(&db, u, "journal", 1, Uuid::new_v4()).await.unwrap_err().1, "storage_full");
    let out = internal::adjust_usage(&db, u, "notes", -250 * MB, Uuid::new_v4()).await.unwrap();
    assert_eq!(out.used, 50 * MB);
    internal::adjust_usage(&db, u, "journal", 10 * MB, Uuid::new_v4()).await.unwrap();
}

#[tokio::test]
async fn deleting_an_account_removes_its_counts() {
    let db = db_or_skip!();
    let u = user(&db, true).await;
    internal::adjust_usage(&db, u, "notes", MB, Uuid::new_v4()).await.unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1").bind(u).execute(&db).await.unwrap();
    assert_eq!(total(&db, u).await, 0);
}

#[tokio::test]
async fn recount_fixes_old_drift_and_leaves_fresh_counts_alone() {
    let db = db_or_skip!();
    let (a, b) = (user(&db, true).await, user(&db, true).await);
    // a reserved 5 MB and crashed before writing; b reserved 5 MB a moment ago and is still writing
    internal::adjust_usage(&db, a, "notes", 5 * MB, Uuid::new_v4()).await.unwrap();
    internal::adjust_usage(&db, b, "notes", 5 * MB, Uuid::new_v4()).await.unwrap();
    sqlx::query("UPDATE storage_usage SET updated_at = now() - interval '1 hour' WHERE user_id = $1").bind(a).execute(&db).await.unwrap();
    let out = internal::apply_recount(&db, "notes", &[(a, 0), (b, 0)]).await.unwrap();
    assert_eq!((out.fixed, out.busy), (1, 1));
    assert_eq!(total(&db, a).await, 0);
    assert_eq!(total(&db, b).await, 5 * MB);
    // a count that matches is left as it is
    let out = internal::apply_recount(&db, "notes", &[(b, 5 * MB)]).await.unwrap();
    assert_eq!((out.fixed, out.busy), (0, 0));
}

/// The library products use, against this service over HTTP: session check, cookie, plan,
/// reserving with retries, refusing over the limit, and the internal token.
#[tokio::test]
async fn products_through_the_library() {
    let db = db_or_skip!();
    let token_secret = "s".repeat(32);
    let state = state(db.clone(), "notes=http://notes.test");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, crate::router(state).into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
    });
    let u = user(&db, true).await;
    sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '1 day')")
        .bind(crate::auth::token_hash("tok-abc"))
        .bind(u)
        .execute(&db)
        .await
        .unwrap();

    let notes = prefill_account::Accounts::new(&format!("http://{addr}"), &token_secret, "notes").unwrap();
    let mut h = axum::http::HeaderMap::new();
    h.insert(axum::http::header::COOKIE, "prefill_session=tok-abc".parse().unwrap());
    let me = notes.session(&h).await.unwrap();
    assert_eq!(me.id, u);
    assert_eq!(me.plan.id, "free");
    assert!(!me.plan.paid);
    h.insert(axum::http::header::COOKIE, "prefill_session=nope".parse().unwrap());
    assert_eq!(notes.session(&h).await.unwrap_err(), prefill_account::Error::Unauthorized);

    let op = Uuid::new_v4();
    notes.reserve(u, 60 * MB, op).await.unwrap();
    notes.reserve(u, 60 * MB, op).await.unwrap(); // a retry
    let journal = prefill_account::Accounts::new(&format!("http://{addr}"), &token_secret, "journal").unwrap();
    assert_eq!(journal.reserve(u, 41 * MB, Uuid::new_v4()).await.unwrap_err(), prefill_account::Error::StorageFull);
    let usage = journal.reserve(u, 40 * MB, Uuid::new_v4()).await.unwrap();
    assert_eq!((usage.used, usage.app_used), (100 * MB, 40 * MB));
    notes.release(u, 10 * MB).await.unwrap();
    assert_eq!(total(&db, u).await, 90 * MB);

    // a wrong internal token gets nothing
    let stranger = prefill_account::Accounts::new(&format!("http://{addr}"), &"z".repeat(32), "notes").unwrap();
    assert_eq!(stranger.reserve(u, 1, Uuid::new_v4()).await.unwrap_err(), prefill_account::Error::Unavailable);
    h.insert(axum::http::header::COOKIE, "prefill_session=tok-abc".parse().unwrap());
    assert_eq!(stranger.session(&h).await.unwrap_err(), prefill_account::Error::Unavailable);
}

/// A stand-in product that notes whose files it was asked to delete.
async fn product() -> (String, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let router = axum::Router::new().route(
        "/internal/purge-files",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| async move {
            seen.lock().unwrap().push(body["user_id"].as_str().unwrap().to_owned());
            axum::Json(json!({ "deleted": 3 }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("notes=http://notes.test|http://{addr}"), asked)
}

/// Someone who paid, stored 300 MB and then lost the plan.
async fn lapsed(db: &PgPool) -> Uuid {
    let b = billing::Billing::for_tests();
    let u = user(db, true).await;
    billing::apply_subscription(db, &b, &format!("a{u}"), "subscription.active", &sub("sub_1", u, "active", "prod_month"), 1000).await.unwrap();
    internal::adjust_usage(db, u, "notes", 300 * MB, Uuid::new_v4()).await.unwrap();
    // each test has one of these, so the shared customer id is free
    billing::apply_subscription(db, &b, &format!("r{u}"), "subscription.revoked", &sub("sub_1", u, "canceled", "prod_month"), 2000).await.unwrap();
    u
}

async fn clock(db: &PgPool, u: Uuid) -> (bool, i16, bool) {
    sqlx::query_as("SELECT over_since IS NOT NULL, over_notices, files_deleted_at IS NOT NULL FROM users WHERE id = $1").bind(u).fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn files_go_only_after_the_warnings_and_sixty_days() {
    let db = db_or_skip!();
    let (apps, asked) = product().await;
    let state = state(db.clone(), &apps);
    let u = lapsed(&db).await;
    let start = Utc::now();
    for (day, notices) in [(0, 1), (1, 1), (30, 2), (53, 3), (59, 3)] {
        lapse::sweep(&state, start + Duration::days(day)).await.unwrap();
        assert_eq!(clock(&db, u).await, (true, notices, false), "day {day}");
    }
    assert!(asked.lock().unwrap().is_empty());
    lapse::sweep(&state, start + Duration::days(60)).await.unwrap();
    assert_eq!(clock(&db, u).await, (true, 3, true));
    // and only once
    lapse::sweep(&state, start + Duration::days(61)).await.unwrap();
    assert_eq!(*asked.lock().unwrap(), vec![u.to_string()]);
}

#[tokio::test]
async fn a_job_that_was_away_still_warns_a_week_ahead() {
    let db = db_or_skip!();
    let (apps, asked) = product().await;
    let state = state(db.clone(), &apps);
    let u = lapsed(&db).await;
    let start = Utc::now();
    lapse::sweep(&state, start).await.unwrap();
    lapse::sweep(&state, start + Duration::days(90)).await.unwrap();
    lapse::sweep(&state, start + Duration::days(96)).await.unwrap();
    assert!(asked.lock().unwrap().is_empty());
    lapse::sweep(&state, start + Duration::days(97)).await.unwrap();
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert!(clock(&db, u).await.2);
}

#[tokio::test]
async fn making_room_or_paying_again_stops_the_clock() {
    let db = db_or_skip!();
    let (apps, asked) = product().await;
    let state = state(db.clone(), &apps);
    let u = lapsed(&db).await;
    let start = Utc::now();
    lapse::sweep(&state, start).await.unwrap();
    internal::adjust_usage(&db, u, "notes", -250 * MB, Uuid::new_v4()).await.unwrap();
    lapse::sweep(&state, start + Duration::days(61)).await.unwrap();
    assert_eq!(clock(&db, u).await, (false, 0, false));

    // over again (a recount), then they subscribe: cleared at once, without waiting for the job
    internal::apply_recount(&db, "journal", &[(u, 300 * MB)]).await.unwrap();
    lapse::sweep(&state, start + Duration::days(62)).await.unwrap();
    assert!(clock(&db, u).await.0);
    billing::apply_subscription(&db, &billing::Billing::for_tests(), "again", "subscription.active", &sub("sub_2", u, "active", "prod_month"), 3000).await.unwrap();
    assert_eq!(clock(&db, u).await, (false, 0, false));
    lapse::sweep(&state, start + Duration::days(200)).await.unwrap();
    assert!(asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_product_that_fails_is_asked_again() {
    let db = db_or_skip!();
    let state_down = state(db.clone(), "notes=http://notes.test|http://127.0.0.1:9");
    let u = lapsed(&db).await;
    let start = Utc::now();
    for day in [0, 53, 60] {
        lapse::sweep(&state_down, start + Duration::days(day)).await.unwrap();
    }
    assert_eq!(clock(&db, u).await, (true, 3, false));
    let (apps, asked) = product().await;
    lapse::sweep(&state(db.clone(), &apps), start + Duration::days(61)).await.unwrap();
    assert_eq!(asked.lock().unwrap().len(), 1);
}
