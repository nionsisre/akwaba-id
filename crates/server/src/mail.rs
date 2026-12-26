//! Outgoing mail: the messages that let a person prove an address or reset a password.
//!
//! The server never waits for the mail server: a message is handed to `Outbox::send`,
//! which returns at once, so the time of an answer tells nothing about whether an
//! account exists. `Smtp` is the real outbox (SMTP submission, TLS required); tests use
//! their own.

use lettre::message::{Mailbox, Message, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use zeroize::Zeroizing;

/// Where messages go. `send` must not block.
pub trait Outbox: Send + Sync {
    fn send(&self, to: &str, subject: &str, text: &str);
}

/// How the connection to the mail server is protected. There is no plain mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// TLS from the first byte (port 465).
    Tls,
    /// STARTTLS, required (port 587).
    Starttls,
}

pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    /// `Akwaba ID <id@example.com>`.
    pub from: String,
}

pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Smtp {
    pub fn new(c: SmtpConfig) -> Result<Smtp, String> {
        let from: Mailbox = c.from.parse().map_err(|e| format!("smtp.from: {e}"))?;
        let b = match c.security {
            Security::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&c.host),
            Security::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&c.host),
        }
        .map_err(|e| format!("smtp.host: {e}"))?;
        let mut b = b
            .port(c.port)
            .timeout(Some(std::time::Duration::from_secs(20)));
        if let (Some(u), Some(p)) = (c.username, c.password) {
            b = b.credentials(Credentials::new(u, p.to_string()));
        }
        Ok(Smtp {
            transport: b.build(),
            from,
        })
    }
}

impl Outbox for Smtp {
    fn send(&self, to: &str, subject: &str, text: &str) {
        let msg = to
            .parse::<Mailbox>()
            .map_err(|e| e.to_string())
            .and_then(|to| {
                Message::builder()
                    .from(self.from.clone())
                    .to(to)
                    .subject(subject)
                    .header(ContentType::TEXT_PLAIN)
                    .body(text.to_owned())
                    .map_err(|e| e.to_string())
            });
        let t = self.transport.clone();
        tokio::spawn(async move {
            // Never the address or the text in the log: they identify the person.
            let r = match msg {
                Ok(m) => t.send(m).await.map(|_| ()).map_err(|e| e.to_string()),
                Err(e) => Err(e),
            };
            if let Err(e) = r {
                eprintln!("{}", serde_json::json!({ "mail": "not sent", "error": e }));
            }
        });
    }
}
