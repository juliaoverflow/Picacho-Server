//! Mail that names its solicitation classes (RFC 3865), sent to an SMTP
//! relay with `SOLICIT=` where it takes that. lettre's transport can neither
//! add MAIL parameters nor say that NO-SOLICITING is offered, so its
//! connection is driven here, with the same TLS and sign-in.
use crate::queue::{classify, Outcome, RelayLogin, MECHANISMS, RELAY_TIMEOUT};
use lettre::address::Envelope;
use lettre::transport::smtp::client::{AsyncSmtpConnection, Tls};
use lettre::transport::smtp::commands::{Data, Ehlo, Mail, Rcpt};
use lettre::transport::smtp::extension::{ClientId, Extension, MailBodyParameter, MailParameter};
use lettre::transport::smtp::response::Severity;
use lettre::transport::smtp::Error;
use std::time::Duration;

/// For the whole exchange: lettre itself waits for replies without end.
const SEND_TIMEOUT: Duration = Duration::from_secs(600);
const QUIT_TIMEOUT: Duration = Duration::from_secs(5);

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

pub(crate) async fn send(host: &str, relay: &RelayLogin, hello: &ClientId, env: &Envelope, raw: &[u8], classes: &[String]) -> Outcome {
    let sent = async {
        let mut c = connect(host, relay, hello).await?;
        let outcome = exchange(&mut c, hello, env, raw, classes).await;
        Ok::<_, Error>((c, outcome))
    };
    match tokio::time::timeout(SEND_TIMEOUT, sent).await {
        Ok(Ok((mut c, outcome))) => {
            let _ = tokio::time::timeout(QUIT_TIMEOUT, c.abort()).await;
            outcome.unwrap_or_else(classify)
        }
        Ok(Err(e)) => classify(e),
        Err(_) => Outcome::Temporary("the relay took too long to answer".into()),
    }
}

async fn exchange(c: &mut AsyncSmtpConnection, hello: &ClientId, env: &Envelope, raw: &[u8], classes: &[String]) -> Result<Outcome, Error> {
    // lettre keeps only the extensions it knows. Another EHLO is allowed at
    // any time (RFC 5321 §4.1.4); where it's refused, the mail goes without.
    let offers = c.command(Ehlo::new(hello.clone())).await.is_ok_and(|r| {
        let mut names = r.message().skip(1).filter_map(|l| l.split_whitespace().next());
        names.any(|n| n.eq_ignore_ascii_case("NO-SOLICITING"))
    });
    if offers {
        transaction(c, env, raw, classes).await
    } else {
        c.send(env, raw).await.map(|_| Outcome::Sent)
    }
}

/// lettre's own, with the parameter.
async fn transaction(c: &mut AsyncSmtpConnection, env: &Envelope, raw: &[u8], classes: &[String]) -> Result<Outcome, Error> {
    let mut params = vec![];
    if !env.to().iter().chain(env.from()).all(|a| a.to_string().is_ascii()) {
        if !c.server_info().supports_feature(Extension::SmtpUtfEight) {
            return Ok(Outcome::Temporary("the relay doesn't support SMTPUTF8 addresses".into()));
        }
        params.push(MailParameter::SmtpUtfEight);
    }
    if !raw.is_ascii() {
        if !c.server_info().supports_feature(Extension::EightBitMime) {
            return Ok(Outcome::Temporary("the relay doesn't support 8BITMIME".into()));
        }
        params.push(MailParameter::Body(MailBodyParameter::EightBitMime));
    }
    params.push(MailParameter::Other { keyword: "SOLICIT".into(), value: Some(classes.join(",")) });
    c.command(Mail::new(env.from().cloned(), params)).await?;
    for to in env.to() {
        c.command(Rcpt::new(to.clone(), vec![])).await?;
    }
    if !c.command(Data).await?.has_code(354) {
        return Ok(Outcome::Temporary("the relay gave an unexpected reply to DATA".into()));
    }
    let done = c.message(raw).await?;
    if done.code().severity != Severity::PositiveCompletion {
        return Ok(Outcome::Temporary("the relay gave an unexpected reply to the message".into()));
    }
    Ok(Outcome::Sent)
}
