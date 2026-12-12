//! prefill accounts: one account for every prefill product. Sign-up, sign-in, sessions,
//! recovery, email changes and devices. Zero-knowledge: it stores the password-derived
//! auth hash, wrapped keys and public keys only. Plans, billing and each product's data
//! stay in that product's own service, which asks this one who is signed in.

mod account;
mod auth;
mod billing;
mod internal;
mod lapse;
mod observe;
mod mail;
mod recovery;
mod util;
#[cfg(test)]
mod db_tests;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Router,
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter, Layer};
use util::RateLimiter;

/// The schema this service owns inside a shared Postgres. One schema per product.
const DEFAULT_SCHEMA: &str = "prefill_accounts";
const TEN_MINUTES: Duration = Duration::from_secs(10 * 60);

pub struct Limits {
    pub prelogin: RateLimiter,
    pub signup: RateLimiter,
    pub login_ip: RateLimiter,
    pub login_email: RateLimiter,
    pub verify: RateLimiter,
    pub resend: RateLimiter,
    pub recover_ip: RateLimiter,
    pub recover_email: RateLimiter,
    pub account: RateLimiter,
}

impl Limits {
    pub(crate) fn new() -> Self {
        Self {
            prelogin: RateLimiter::new(60, TEN_MINUTES),
            signup: RateLimiter::new(10, TEN_MINUTES),
            login_ip: RateLimiter::new(30, TEN_MINUTES),
            login_email: RateLimiter::new(10, TEN_MINUTES),
            verify: RateLimiter::new(30, TEN_MINUTES),
            resend: RateLimiter::new(3, TEN_MINUTES),
            recover_ip: RateLimiter::new(20, TEN_MINUTES),
            recover_email: RateLimiter::new(8, TEN_MINUTES),
            account: RateLimiter::new(5, TEN_MINUTES),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub limits: Arc<Limits>,
    pub trust_proxy: bool,
    pub cookie_secure: bool,
    /// `Domain` of the session cookie, e.g. `prefill.here`, so one sign-in covers every
    /// product's subdomain. Empty means a host-only cookie (local dev, a single product).
    pub cookie_domain: Arc<str>,
    /// Server secret: makes the salts shown for unknown emails unguessable.
    pub secret: Arc<[u8]>,
    /// Salt and hash burned on logins for unknown emails.
    pub dummy_auth: Arc<([u8; 16], [u8; 32])>,
    /// New accounts must confirm their email before they can store anything.
    pub require_verification: bool,
    pub mail: Arc<mail::Mailer>,
    /// The products that use these accounts: their public address (for links in emails) and
    /// where to ask them to delete a user's data. The first one is the default.
    pub apps: Arc<[internal::App]>,
    /// Shared with the product services; they send it to read sessions and this service sends
    /// it when it asks them to delete a user's data.
    pub internal_token: Arc<str>,
    pub http: reqwest::Client,
    /// Polar, when paid plans are open.
    pub billing: Option<Arc<billing::Billing>>,
}

/// Schema names are interpolated into `CREATE SCHEMA`, so only allow plain identifiers.
fn valid_schema(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && name.len() <= 63
        && !name.starts_with("pg_")
}

/// Create the schema if it is missing. Checks first, so a role that owns an
/// existing schema but cannot create schemas in the database still starts.
async fn ensure_schema(db: &PgPool, schema: &str) -> anyhow::Result<()> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)")
        .bind(schema)
        .fetch_one(db)
        .await?;
    if !exists {
        // Safe: `schema` passed `valid_schema` (lowercase letters, digits, `_`).
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(db)
            .await?;
        tracing::info!(schema, "created schema");
    }
    Ok(())
}

async fn health(State(state): State<AppState>) -> StatusCode {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub(crate) fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/auth/prelogin", post(auth::prelogin))
        .route("/api/auth/signup", post(auth::signup))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/verify-email", post(auth::verify_email))
        .route("/api/auth/resend-verification", post(auth::resend_verification))
        .route("/api/auth/recover/start", post(recovery::start))
        .route("/api/auth/recover/finish", post(recovery::finish))
        .route("/api/account/password", post(account::change_password))
        .route("/api/account/recovery-key", post(account::rotate_recovery_key))
        .route("/api/account/delete", post(account::delete_account))
        .route("/api/account/sessions", get(account::list_sessions))
        .route("/api/account/sessions/revoke-others", post(account::revoke_other_sessions))
        .route("/api/account/sessions/{id}", axum::routing::delete(account::revoke_session))
        .route("/api/account/email", post(account::start_email_change))
        .route("/api/auth/confirm-email-change", post(account::confirm_email_change))
        .route("/api/account/me", get(auth::me))
        .route("/api/billing", get(billing::info))
        .route("/api/billing/checkout", post(billing::checkout))
        .route("/api/billing/portal", post(billing::portal))
        .route("/api/billing/change", post(billing::change))
        .route("/api/billing/cancel", post(billing::cancel))
        .route("/api/billing/resume", post(billing::resume))
        .route("/api/billing/webhook", post(billing::webhook))
        .route("/internal/session", get(internal::session))
        .route("/internal/usage", post(internal::adjust).put(internal::recount))
        // One line per request: status and time, inside the request's own span (id, route).
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(tower_http::trace::DefaultMakeSpan::new().level(tracing::Level::DEBUG))
                .on_response(tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO))
                // handlers log the cause themselves; this line is only context for it
                .on_failure(tower_http::trace::DefaultOnFailure::new().level(tracing::Level::WARN)),
        )
        .layer(axum::middleware::from_fn(observe::request))
        .with_state(state)
}

fn env_flag(name: &str, default: bool) -> bool {
    match std::env::var(name).as_deref() {
        Ok("1" | "true") => true,
        Ok("0" | "false") => false,
        _ => default,
    }
}

/// Email settings. Verification needs a way to send mail: SMTP in production,
/// or `LOG_EMAILS=true` to print links in the log (local dev). A self-hoster with
/// no mail server can set `REQUIRE_EMAIL_VERIFICATION=false` instead.
fn mail_config(require_verification: bool) -> anyhow::Result<mail::Mailer> {
    if !require_verification {
        tracing::warn!("email verification is off: anyone can use any address");
        return Ok(mail::Mailer::Log);
    }
    let smtp_url = std::env::var("SMTP_URL").unwrap_or_default();
    let resend_key = std::env::var("RESEND_API_KEY").unwrap_or_default();
    let mailer = if !resend_key.is_empty() {
        let from = std::env::var("MAIL_FROM").unwrap_or_default();
        anyhow::ensure!(!from.is_empty(), "MAIL_FROM is required with RESEND_API_KEY, e.g. `prefill <no-reply@example.com>`");
        mail::Mailer::resend(&resend_key, &from)?
    } else if !smtp_url.is_empty() {
        let from = std::env::var("MAIL_FROM").unwrap_or_default();
        anyhow::ensure!(!from.is_empty(), "MAIL_FROM is required with SMTP_URL, e.g. `prefill <no-reply@example.com>`");
        mail::Mailer::smtp(&smtp_url, &from)?
    } else if env_flag("LOG_EMAILS", false) {
        tracing::warn!("LOG_EMAILS is on: verification links are written to the log, not emailed");
        mail::Mailer::Log
    } else {
        anyhow::bail!(
            "email verification is on but no mail is configured. Set RESEND_API_KEY (or SMTP_URL) and MAIL_FROM, \
             or LOG_EMAILS=true for local dev, or REQUIRE_EMAIL_VERIFICATION=false"
        );
    };
    Ok(mailer)
}

fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    // The reporter starts before the runtime so it also sees panics in worker threads.
    let reporter = observe::init();
    let json_logs = std::env::var("LOG_FORMAT").is_ok_and(|v| v == "json");
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("accounts_api=info,tower_http=info"));
    let lines = if json_logs { tracing_subscriber::fmt::layer().json().boxed() } else { tracing_subscriber::fmt::layer().boxed() };
    // Errors become reports; warnings and info become the breadcrumbs shown with them.
    tracing_subscriber::registry().with(filter).with(lines).with(reporter.is_some().then(|| sentry::integrations::tracing::ErrorLayer::new().with_filter(tracing_subscriber::filter::LevelFilter::ERROR)))
        .with(reporter.is_some().then(sentry::integrations::tracing::BreadcrumbLayer::new)).init();
    if reporter.is_some() {
        tracing::info!("error reporting is on");
    }
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(run())
}

async fn run() -> anyhow::Result<()> {

    let database_url = std::env::var("DATABASE_URL")
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is not set; point it at the shared Postgres"))?;
    let secret = std::env::var("AUTH_SECRET").unwrap_or_default();
    anyhow::ensure!(
        secret.len() >= 32,
        "AUTH_SECRET must be set to at least 32 random characters (e.g. `openssl rand -base64 32`)"
    );
    let bind: SocketAddr = std::env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8090".into())
        .parse()?;
    let trust_proxy = env_flag("TRUST_PROXY", false);
    // Secure cookies are the default; turn off only for plain-http local dev.
    let cookie_secure = env_flag("COOKIE_SECURE", true);

    let require_verification = env_flag("REQUIRE_EMAIL_VERIFICATION", true);
    let mail = mail_config(require_verification)?;
    let apps = internal::apps_from_env()?;
    let internal_token = std::env::var("INTERNAL_TOKEN").unwrap_or_default();
    anyhow::ensure!(
        internal_token.len() >= 32,
        "INTERNAL_TOKEN must be set to at least 32 random characters, the same value every product service uses"
    );
    let cookie_domain = std::env::var("COOKIE_DOMAIN").unwrap_or_default().trim().trim_start_matches('.').to_owned();
    anyhow::ensure!(
        cookie_domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
        "COOKIE_DOMAIN must be a plain domain like prefill.here"
    );

    let schema = std::env::var("DATABASE_SCHEMA").unwrap_or_else(|_| DEFAULT_SCHEMA.into());
    anyhow::ensure!(valid_schema(&schema), "DATABASE_SCHEMA must be a lowercase identifier, got {schema:?}");

    // Every connection resolves unqualified names in this schema only, so the
    // tables and sqlx's own `_sqlx_migrations` never land in `public` or in
    // another product's schema.
    let options = database_url
        .parse::<PgConnectOptions>()?
        .options([("search_path", schema.as_str())]);
    let db = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await?;
    ensure_schema(&db, &schema).await?;
    sqlx::migrate!("./migrations").run(&db).await?;
    tracing::info!(schema, "migrations applied");

    let state = AppState {
        db,
        limits: Arc::new(Limits::new()),
        trust_proxy,
        cookie_secure,
        cookie_domain: cookie_domain.into(),
        secret: secret.into_bytes().into(),
        dummy_auth: Arc::new(auth::make_dummy_auth()),
        require_verification,
        mail: Arc::new(mail),
        apps: apps.into(),
        internal_token: internal_token.into(),
        http: reqwest::Client::builder().timeout(Duration::from_secs(20)).build()?,
        billing: billing::Billing::from_env()?.map(Arc::new),
    };
    {
        let db = state.db.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
            loop {
                tick.tick().await;
                if let Err(e) = billing::prune_events(&db).await {
                    tracing::error!(error = %e, "pruning old webhook deliveries failed");
                }
                if let Err(e) = internal::prune_usage_ops(&db).await {
                    tracing::error!(error = %e, "pruning old usage retry ids failed");
                }
            }
        });
    }
    if require_verification {
        let db = state.db.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60 * 60));
            loop {
                tick.tick().await;
                match auth::delete_stale_unverified(&db).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(deleted = n, "removed unverified accounts older than 7 days"),
                    Err(e) => tracing::error!(error = %e, "unverified account cleanup failed"),
                }
            }
        });
    }
    // Only where there are plans to end and a way to warn people first.
    if state.billing.is_some() && require_verification {
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60 * 60));
            loop {
                tick.tick().await;
                if let Err(e) = lapse::sweep(&state, chrono::Utc::now()).await {
                    tracing::error!(error = %e, "handling ended plans failed");
                }
            }
        });
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "accounts-api listening");
    axum::serve(listener, router(state).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_names() {
        for ok in ["prefill_accounts", "accounts", "_x1"] {
            assert!(valid_schema(ok), "{ok}");
        }
        for bad in ["", "Notes", "1notes", "pg_temp", "a-b", "a\"; DROP", "public.x"] {
            assert!(!valid_schema(bad), "{bad}");
        }
    }
}
