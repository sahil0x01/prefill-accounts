//! Error reporting and request tracing.
//!
//! Errors go to a Sentry-compatible tracker (Bugsink) when `SENTRY_DSN` is set, and nowhere
//! otherwise. This service never sees anyone's password or keys, but it still sees who is calling and what they send, so reports are scrubbed: no request
//! bodies, headers, cookies, query strings or IP addresses ever leave the process. Every
//! request gets an id, returned as `X-Request-Id`, tagged on its logs and on any report, so
//! a user's "it failed around 14:02, code ab12…" leads straight to the event.

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue},
    middleware::Next,
    response::Response,
};
use sentry::{Hub, SentryFutureExt};
use std::{borrow::Cow, sync::Arc};
use tracing::Instrument;

const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Start the reporter. Keep the returned guard alive for the life of the process: dropping it
/// flushes what is queued. `None` when no DSN is configured.
pub fn init() -> Option<sentry::ClientInitGuard> {
    let dsn = std::env::var("SENTRY_DSN").ok().filter(|v| !v.trim().is_empty())?;
    let mut options = sentry::ClientOptions::default();
    options.release = Some(Cow::Borrowed(concat!("accounts-api@", env!("CARGO_PKG_VERSION"))));
    options.environment = Some(
        std::env::var("SENTRY_ENVIRONMENT")
            .ok()
            .filter(|v| !v.is_empty())
            .map_or(Cow::Borrowed("production"), Cow::Owned),
    );
    options.send_default_pii = false;
    options.attach_stacktrace = true;
    options.server_name = None;
    options.before_send = Some(Arc::new(|event| Some(scrub(event))));
    let guard = sentry::init((dsn, options));
    guard.is_enabled().then_some(guard)
}

/// Remove everything about the caller that a report does not need.
fn scrub(mut event: sentry::protocol::Event<'static>) -> sentry::protocol::Event<'static> {
    event.request = None;
    event.server_name = None;
    event.user = event.user.take().map(|u| sentry::protocol::User { id: u.id, ..Default::default() });
    event.contexts.retain(|k, _| matches!(k.as_str(), "os" | "runtime" | "rust" | "Rust Tracing Fields"));
    event.extra.clear();
    event
}

/// `/api/records/3f2a…` → `/api/records/:id`, so reports group by route, not by record.
fn route_of(path: &str) -> String {
    path.split('/')
        .map(|s| if uuid::Uuid::parse_str(s).is_ok() { ":id" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

fn valid_id(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Give every request an id, put it on its log lines and on any error report, and return it
/// in `X-Request-Id`. A caller-supplied id (from the proxy) is kept when it looks sane.
pub async fn request(req: Request, next: Next) -> Response {
    let id = req
        .headers()
        .get(&REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|v| valid_id(v))
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let route = route_of(req.uri().path());
    let method = req.method().clone();

    let hub = Arc::new(Hub::new_from_top(Hub::current()));
    hub.configure_scope(|s| {
        s.set_tag("request_id", &id);
        s.set_tag("route", format!("{method} {route}"));
    });
    let span = tracing::info_span!("request", request_id = %id, route = %route, method = %method);

    let mut res = next.run(req).instrument(span).bind_hub(hub).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        res.headers_mut().insert(REQUEST_ID, v);
    }
    res
}

/// Tag the current request's reports with the signed-in account (an id only, never an email).
pub fn identify(user_id: uuid::Uuid) {
    Hub::current().configure_scope(|s| {
        s.set_user(Some(sentry::protocol::User { id: Some(user_id.to_string()), ..Default::default() }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_drop_ids() {
        assert_eq!(route_of("/api/account/sessions/3f2a1b4c-0000-4000-8000-000000000001"), "/api/account/sessions/:id");
        assert_eq!(route_of("/api/account/me"), "/api/account/me");
    }

    #[test]
    fn request_ids_are_sane() {
        assert!(valid_id("a1b2c3d4-e5f6"));
        assert!(!valid_id("short"));
        assert!(!valid_id("has space in it here"));
        assert!(!valid_id(&"x".repeat(65)));
    }

    #[test]
    fn reports_carry_no_request_data() {
        let mut e = sentry::protocol::Event::default();
        e.request = Some(Default::default());
        e.user = Some(sentry::protocol::User { id: Some("u".into()), email: Some("a@b.c".into()), ip_address: Some(Default::default()), ..Default::default() });
        e.extra.insert("body".into(), "secret".into());
        let e = scrub(e);
        assert!(e.request.is_none() && e.extra.is_empty());
        let u = e.user.unwrap();
        assert_eq!(u.id.as_deref(), Some("u"));
        assert!(u.email.is_none() && u.ip_address.is_none());
    }
}
