//! Outbound mail for magic-link sign-in, through the configured relay.
//! Blocking I/O; callers wrap in `spawn_blocking`.

use anyhow::{Context, anyhow};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::config::SmtpConfig;

pub fn send(cfg: &SmtpConfig, to: &str, subject: &str, body: String) -> anyhow::Result<()> {
    let email = Message::builder()
        .from(cfg.from.parse::<Mailbox>().context("smtp.from")?)
        .to(to.parse::<Mailbox>().context("magic-link recipient")?)
        .subject(subject)
        .body(body)?;
    let password = cfg
        .password_env
        .as_ref()
        .and_then(|e| std::env::var(e).ok());
    let builder = match cfg.mode.as_deref().unwrap_or("plain") {
        "tls" => SmtpTransport::relay(&cfg.host)?,
        "starttls" => SmtpTransport::starttls_relay(&cfg.host)?,
        _ => SmtpTransport::builder_dangerous(&cfg.host),
    };
    let builder = builder.port(cfg.port);
    let builder = match (&cfg.username, password) {
        (Some(u), Some(p)) => builder.credentials(Credentials::new(u.to_owned(), p)),
        (Some(_), None) => {
            return Err(anyhow!(
                "smtp.username is set but its password env is missing"
            ));
        }
        _ => builder,
    };
    builder
        .build()
        .send(&email)
        .map_err(|e| anyhow!("smtp send to {to} failed: {e}"))?;
    Ok(())
}
