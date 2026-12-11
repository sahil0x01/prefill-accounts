//! Outgoing email. Used for one thing today: verifying an address.
//!
//! Hosted production sends over SMTP (Resend, SES, anything with an SMTP URL).
//! Self-hosters without a mail server can either turn verification off or log
//! the messages (`LOG_EMAILS=true`), which is also what local dev uses.

use lettre::{
    message::Mailbox, transport::smtp::AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
};

pub enum Mailer {
    Smtp {
        transport: Box<AsyncSmtpTransport<Tokio1Executor>>,
        from: Mailbox,
    },
    /// Resend's HTTP API: one request per message, no SMTP connection to keep alive.
    Resend {
        http: reqwest::Client,
        key: String,
        from: String,
    },
    /// Writes the message to the log instead of sending it. Development only:
    /// the log then contains working verification links.
    Log,
}

impl Mailer {
    /// `smtp_url` like `smtps://user:password@smtp.example.com:465`.
    pub fn smtp(smtp_url: &str, from: &str) -> anyhow::Result<Self> {
        let from: Mailbox = from
            .parse()
            .map_err(|e| anyhow::anyhow!("MAIL_FROM must look like `prefill <no-reply@example.com>`: {e}"))?;
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
            .map_err(|e| anyhow::anyhow!("SMTP_URL is not valid: {e}"))?
            .build();
        Ok(Self::Smtp { transport: Box::new(transport), from })
    }

    /// `from` like `prefill <no-reply@example.com>`; the domain must be verified in Resend.
    pub fn resend(key: &str, from: &str) -> anyhow::Result<Self> {
        from.parse::<Mailbox>()
            .map_err(|e| anyhow::anyhow!("MAIL_FROM must look like `prefill <no-reply@example.com>`: {e}"))?;
        Ok(Self::Resend { http: reqwest::Client::new(), key: key.to_owned(), from: from.to_owned() })
    }

    pub async fn send(&self, to: &str, subject: &str, body: String) -> anyhow::Result<()> {
        match self {
            Self::Smtp { transport, from } => {
                let message = Message::builder()
                    .from(from.clone())
                    .to(to.parse()?)
                    .subject(subject)
                    .body(body)?;
                transport.send(message).await?;
                Ok(())
            }
            Self::Resend { http, key, from } => {
                let res = http
                    .post("https://api.resend.com/emails")
                    .bearer_auth(key)
                    .json(&serde_json::json!({ "from": from, "to": [to], "subject": subject, "text": body }))
                    .send()
                    .await?;
                if !res.status().is_success() {
                    let status = res.status();
                    anyhow::bail!("Resend refused the message ({status}): {}", res.text().await.unwrap_or_default());
                }
                Ok(())
            }
            Self::Log => {
                tracing::info!(to, subject, "email not sent (LOG_EMAILS):\n{body}");
                Ok(())
            }
        }
    }
}

pub fn verification_email(link: &str) -> (&'static str, String) {
    (
        "Verify your email for prefill",
        format!(
            "Open this link to verify your email address:\n\n{link}\n\n\
             It works once and expires in 24 hours. If you didn't create a prefill account, \
             you can ignore this email.\n"
        ),
    )
}

/// A heads-up that something security-relevant happened to the account.
pub fn email_change_email(link: &str) -> (&'static str, String) {
    (
        "Confirm your new email for prefill",
        format!(
            "Open this link to make this the email address for your prefill account:\n\n{link}\n\n\
             It works once and expires in 24 hours. Until you open it, your account keeps its \
             current address. If you didn't ask for this, you can ignore this email.\n"
        ),
    )
}

pub fn security_notice_email(what: &str) -> (&'static str, String) {
    (
        "Security notice for your prefill account",
        format!(
            "{what}.\n\n\
             If that was you, there's nothing to do. If it wasn't, someone may have your password \
             or recovery key: log in and change your password and make a new recovery key now.\n"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_email_contains_the_link() {
        let (subject, body) = verification_email("https://app.example.com/verify#abc");
        assert!(subject.contains("Verify"));
        assert!(body.contains("https://app.example.com/verify#abc"));
    }

    #[test]
    fn smtp_config_is_validated() {
        assert!(Mailer::smtp("smtps://u:p@smtp.example.com:465", "prefill <no-reply@example.com>").is_ok());
        assert!(Mailer::smtp("not a url", "prefill <no-reply@example.com>").is_err());
        assert!(Mailer::smtp("smtps://u:p@smtp.example.com:465", "not an address").is_err());
    }
}
