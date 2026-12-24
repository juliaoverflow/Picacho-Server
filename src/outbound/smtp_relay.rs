//! Mail to an SMTP relay with parameters lettre's transport can't send: DSN
//! (RFC 3461 §5.2.1), DELIVERBY (RFC 2852 §4.1.4) and solicitation classes
//! (RFC 3865 §2.7), each where the relay offers it. Neither does the
//! transport say what's offered, so its connection is driven here, with the
//! same TLS and sign-in.
use super::{Dsn, RcptOutcome};
use crate::queue::{classify, Outcome, RelayLogin, MECHANISMS, RELAY_TIMEOUT};
use lettre::address::Envelope;
use lettre::transport::smtp::client::{AsyncSmtpConnection, Tls};
use lettre::transport::smtp::commands::{Data, Ehlo};
use lettre::transport::smtp::extension::{ClientId, Extension};
use lettre::transport::smtp::response::Severity;
use lettre::transport::smtp::Error;
use std::collections::HashSet;
use std::time::Duration;

/// For the whole exchange: lettre itself waits for replies without end.
const SEND_TIMEOUT: Duration = Duration::from_secs(600);
const QUIT_TIMEOUT: Duration = Duration::from_secs(5);

/// What the next server is to be told of a message.
pub(crate) struct Parameters<'a> {
    pub classes: Vec<String>,
    pub dsn: &'a Dsn,
}

impl Parameters<'_> {
    /// Whether there's anything to tell about mail to `rcpts`.
    pub fn any(&self, rcpts: &[String]) -> bool {
        let d = self.dsn;
        !self.classes.is_empty() || d.by.is_some() || !d.ret.is_empty() || !d.envid.is_empty() || rcpts.iter().any(|r| d.rcpts.get(r).is_some_and(|r| !r.notify.is_empty() || !r.orcpt.is_empty()))
    }
}

async fn connect(host: &str, relay: &RelayLogin, hello: &ClientId) -> Result<AsyncSmtpConnection, Error> {
    let wrapper = if let Tls::Wrapper(p) = &relay.tls { Some(p.clone()) } else { None };
    let mut c = AsyncSmtpConnection::connect_tokio1((host, relay.port), Some(RELAY_TIMEOUT), hello, wrapper, None).await?;
    match &relay.tls {
        Tls::Required(p) => c.starttls(p.clone(), hello).await?,
        Tls::Opportunistic(p) if c.can_starttls() => c.starttls(p.clone(), hello).await?,
        _ => {}
    }
    if let Some(login) = &relay.credentials {
        c.auth(MECHANISMS, login).await?;
    }
    Ok(c)
}

pub(crate) async fn send(host: &str, relay: &RelayLogin, hello: &ClientId, env: &Envelope, raw: &[u8], p: &Parameters<'_>) -> RcptOutcome {
    let sent = async {
        let mut c = connect(host, relay, hello).await?;
        let outcome = exchange(&mut c, hello, env, raw, p).await;
        Ok::<_, Error>((c, outcome))
    };
    match tokio::time::timeout(SEND_TIMEOUT, sent).await {
        Ok(Ok((mut c, outcome))) => {
            let _ = tokio::time::timeout(QUIT_TIMEOUT, c.abort()).await;
            outcome.unwrap_or_else(|e| classify(e).into_rcpt())
        }
        Ok(Err(e)) => classify(e).into_rcpt(),
        Err(_) => RcptOutcome::Temporary("the relay took too long to answer".into()),
    }
}

async fn exchange(c: &mut AsyncSmtpConnection, hello: &ClientId, env: &Envelope, raw: &[u8], p: &Parameters<'_>) -> Result<RcptOutcome, Error> {
    // lettre keeps only the extensions it knows. Another EHLO is allowed at
    // any time (RFC 5321 §4.1.4); where it's refused, the mail goes without.
    let offers: HashSet<String> = match c.command(Ehlo::new(hello.clone())).await {
        Ok(r) => r.message().skip(1).filter_map(|l| l.split_whitespace().next()).map(str::to_ascii_uppercase).collect(),
        Err(_) => HashSet::new(),
    };
    let (dsn, by, solicit) = (offers.contains("DSN"), offers.contains("DELIVERBY"), offers.contains("NO-SOLICITING"));
    if !(dsn || by || solicit) {
        return c.send(env, raw).await.map(|_| Outcome::Sent.into_rcpt());
    }
    let mut mail = format!("MAIL FROM:<{}>", env.from().map_or("", |a| a.as_ref()));
    if !env.to().iter().chain(env.from()).all(|a| a.to_string().is_ascii()) {
        if !c.server_info().supports_feature(Extension::SmtpUtfEight) {
            return Ok(RcptOutcome::Temporary("the relay doesn't support SMTPUTF8 addresses".into()));
        }
        mail.push_str(" SMTPUTF8");
    }
    if !raw.is_ascii() {
        if !c.server_info().supports_feature(Extension::EightBitMime) {
            return Ok(RcptOutcome::Temporary("the relay doesn't support 8BITMIME".into()));
        }
        mail.push_str(" BODY=8BITMIME");
    }
    if by {
        mail.push_str(&p.dsn.by_parameter());
    }
    if solicit && !p.classes.is_empty() {
        mail.push_str(&format!(" SOLICIT={}", p.classes.join(",")));
    }
    if dsn {
        mail.push_str(&p.dsn.mail_parameters());
    }
    c.command(mail + "\r\n").await?;
    for to in env.to() {
        let to: &str = to.as_ref();
        let asked = if dsn { p.dsn.rcpt_parameters(to, by) } else { String::new() };
        c.command(format!("RCPT TO:<{to}>{asked}\r\n")).await?;
    }
    if !c.command(Data).await?.has_code(354) {
        return Ok(RcptOutcome::Temporary("the relay gave an unexpected reply to DATA".into()));
    }
    let done = c.message(raw).await?;
    if done.code().severity != Severity::PositiveCompletion {
        return Ok(RcptOutcome::Temporary("the relay gave an unexpected reply to the message".into()));
    }
    Ok(RcptOutcome::Sent { relayed: !dsn, tracked: None, by })
}
