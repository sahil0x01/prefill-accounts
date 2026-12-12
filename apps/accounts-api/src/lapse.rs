//! After a paid plan ends. Someone who then stores more than the free plan holds can still read,
//! export and delete for [`GRACE_DAYS`], but holding their files costs money every month, so
//! after that the files are deleted. Records (notes, journal pages, tasks) are never deleted.
//!
//! Deleting can't be undone, so it happens only when all of these are true:
//!
//! - they have paid before, are on the free plan now, and store more than it holds;
//! - [`GRACE_DAYS`] have passed since that was first seen;
//! - the last warning was emailed at least [`LAST_WARNING_DAYS`] ago. An email that can't be sent
//!   holds everything back, and so does a job that didn't run: the dates move, never the other way.
//!
//! Paying again, or getting under the limit, stops the clock and forgets it.

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::{internal, mail, AppState};

pub const GRACE_DAYS: i64 = 60;
/// Days after the clock starts at which each warning goes out. The last one is a week before.
const WARNING_DAYS: [i64; 3] = [0, 30, 53];
const LAST_WARNING_DAYS: i64 = 7;

/// True for someone (as `u`) on the free plan storing more than it holds.
const OVER: &str = "u.plan_id = 'free' AND
    COALESCE((SELECT sum(bytes) FROM storage_usage s WHERE s.user_id = u.id), 0) > (SELECT storage_limit_bytes FROM plans WHERE id = 'free')";

/// The day the files go, as things stand. Never sooner than a week after the last warning.
pub fn deletion_date(over_since: DateTime<Utc>, notices: i16, noticed_at: Option<DateTime<Utc>>) -> DateTime<Utc> {
    let planned = over_since + Duration::days(GRACE_DAYS);
    match noticed_at {
        Some(at) if notices as usize == WARNING_DAYS.len() => planned.max(at + Duration::days(LAST_WARNING_DAYS)),
        _ => planned,
    }
}

/// How many warnings should have gone out by now.
fn warnings_due(over_since: DateTime<Utc>, now: DateTime<Utc>) -> i16 {
    WARNING_DAYS.iter().filter(|&&d| now - over_since >= Duration::days(d)).count() as i16
}

/// Start and stop clocks, send the warnings that are due, and delete the files whose time is up.
/// Safe to run as often as you like. One person's failure doesn't hold up the rest.
pub async fn sweep(state: &AppState, now: DateTime<Utc>) -> anyhow::Result<()> {
    // Safe: `OVER` is a constant.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE users u SET over_since = NULL, over_notices = 0, over_noticed_at = NULL, files_deleted_at = NULL
         WHERE u.over_since IS NOT NULL AND NOT ({OVER})"
    )))
    .execute(&state.db)
    .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE users u SET over_since = $1 WHERE u.over_since IS NULL AND u.billing_customer_id IS NOT NULL AND {OVER}"
    )))
    .bind(now)
    .execute(&state.db)
    .await?;
    let waiting: Vec<(Uuid, String, DateTime<Utc>, i16, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT id, email, over_since, over_notices, over_noticed_at FROM users WHERE over_since IS NOT NULL AND files_deleted_at IS NULL",
    )
    .fetch_all(&state.db)
    .await?;
    for (user, email, since, sent, noticed_at) in waiting {
        if let Err(e) = step(state, now, user, &email, since, sent, noticed_at).await {
            tracing::error!(%user, error = %e, "could not handle an ended plan, will retry");
        }
    }
    Ok(())
}

async fn step(state: &AppState, now: DateTime<Utc>, user: Uuid, email: &str, since: DateTime<Utc>, sent: i16, noticed_at: Option<DateTime<Utc>>) -> anyhow::Result<()> {
    let due = warnings_due(since, now);
    let apps: Vec<&str> = state.apps.iter().map(|a| a.url.as_str()).collect();
    if sent < due {
        // A job that missed some days sends only the latest warning, with a date it can keep.
        let date = deletion_date(since, due, Some(now));
        let (subject, body) = mail::files_warning_email(&date.format("%-d %B %Y").to_string(), &apps);
        state.mail.send(email, subject, body).await?;
        sqlx::query("UPDATE users SET over_notices = $2, over_noticed_at = $3 WHERE id = $1 AND over_since IS NOT NULL")
            .bind(user)
            .bind(due)
            .bind(now)
            .execute(&state.db)
            .await?;
        return Ok(());
    }
    if sent as usize != WARNING_DAYS.len() || now < deletion_date(since, sent, noticed_at) {
        return Ok(());
    }
    // Look again right before deleting: they may have just paid or made room.
    let still: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {OVER} FROM users u WHERE u.id = $1")))
        .bind(user)
        .fetch_one(&state.db)
        .await?;
    if !still {
        return Ok(());
    }
    let deleted = internal::purge_files(state, user).await?;
    sqlx::query("UPDATE users SET files_deleted_at = $2 WHERE id = $1 AND over_since IS NOT NULL")
        .bind(user)
        .bind(now)
        .execute(&state.db)
        .await?;
    tracing::info!(%user, deleted, "deleted the files of an ended plan");
    if deleted > 0 {
        let (subject, body) = mail::files_deleted_email(&apps);
        state.mail.send(email, subject, body).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_and_dates() {
        let t = Utc::now();
        let day = |n| t + Duration::days(n);
        assert_eq!([0, 29, 30, 52, 53, 90].map(|n| warnings_due(t, day(n))), [1, 1, 2, 2, 3, 3]);
        assert_eq!(deletion_date(t, 0, None), day(60));
        assert_eq!(deletion_date(t, 2, Some(day(58))), day(60));
        assert_eq!(deletion_date(t, 3, Some(day(53))), day(60));
        // a last warning that went out late pushes the date back
        assert_eq!(deletion_date(t, 3, Some(day(80))), day(87));
    }
}
