//! WebSocket (RFC 6455) over HTTP/1.1 upgrades and HTTP/2 Extended CONNECT
//! (RFC 8441), with permessage-deflate (RFC 7692): the opening handshake
//! and the frames. tungstenite, behind axum's own, has no deflate.
//!
//! Each message is compressed on its own (no context takeover either way),
//! so an idle connection keeps no deflate state and one message's length
//! says nothing about another's. The size limit is the inflated message's,
//! checked while inflating.
use axum::body::Body;
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode, Version};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::{Buf, BytesMut};
use hyper::upgrade::OnUpgrade;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// Close codes (RFC 6455 §7.4.1).
pub const NORMAL: u16 = 1000;
pub const GOING_AWAY: u16 = 1001;
pub const PROTOCOL: u16 = 1002;
pub const INVALID_DATA: u16 = 1007;
pub const POLICY: u16 = 1008;
pub const TOO_BIG: u16 = 1009;

/// The most bytes read, and written, at once.
const CHUNK: usize = 16 * 1024;
/// How long one write may go without the client taking anything.
const WRITE_STALL: Duration = Duration::from_secs(30);
/// How long a message begun may go without another byte.
const READ_STALL: Duration = Duration::from_secs(120);
/// A connection silent this long is pinged: a dead peer then ends it by
/// TCP's own timeout. Clients aren't cut off for a late Pong, since some
/// read only when they want something.
const QUIET: Duration = Duration::from_secs(240);
/// How long the client has to answer a Close.
const CLOSING: Duration = Duration::from_secs(3);
/// Messages shorter than this go uncompressed.
const COMPRESS_FROM: usize = 128;
/// Messages longer than this are compressed off the async threads.
const COMPRESS_APART: usize = 256 * 1024;

const DEFLATE: &str = "permessage-deflate";
/// The largest deflate window (32 KiB), used unless the client wants less.
const MAX_WINDOW: u8 = 15;
/// The end of a sync flush, left out of each message (RFC 7692 §7.2.1).
const FLUSH_TAIL: [u8; 4] = [0, 0, 0xff, 0xff];

// ------------------------------------------------------------------ handshake

/// A valid opening handshake (RFC 6455 §4.2.1, RFC 8441 §5).
pub struct Handshake {
    on_upgrade: OnUpgrade,
    /// Its `Sec-WebSocket-Accept`; none over HTTP/2.
    accept: Option<String>,
    protocol: Option<&'static str>,
    deflate: Option<Deflate>,
}

/// Compression as agreed.
#[derive(Debug, PartialEq, Eq)]
struct Deflate {
    /// The `Sec-WebSocket-Extensions` answer.
    answer: String,
    /// The window messages are compressed with, as a power of two.
    window: u8,
}

fn refused(status: StatusCode, why: &'static str) -> Box<Response> {
    Box::new((status, why).into_response())
}

fn wrong_method(allow: &'static str) -> Box<Response> {
    Box::new((StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)], "A WebSocket opens with GET over HTTP/1.1 and CONNECT over HTTP/2.").into_response())
}

/// Whether a comma-separated header names `token`.
fn lists(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).any(|t| t.trim().eq_ignore_ascii_case(token))
}

impl Handshake {
    /// Reads the handshake of a request that may take subprotocol `protocol`.
    pub fn read(parts: &mut Parts, protocol: &'static str) -> Result<Handshake, Box<Response>> {
        let h2 = parts.version >= Version::HTTP_2;
        let accept = if h2 {
            if parts.method != Method::CONNECT {
                return Err(wrong_method("CONNECT"));
            }
            // RFC 9220 §3: 501 for a `:protocol` that isn't known.
            if parts.extensions.get::<hyper::ext::Protocol>().is_none_or(|p| !p.as_str().eq_ignore_ascii_case("websocket")) {
                return Err(refused(StatusCode::NOT_IMPLEMENTED, "Only WebSocket is offered here."));
            }
            None
        } else {
            if parts.method != Method::GET {
                return Err(wrong_method("GET"));
            }
            if parts.version < Version::HTTP_11 || !lists(&parts.headers, header::CONNECTION, "upgrade") || !lists(&parts.headers, header::UPGRADE, "websocket") {
                return Err(refused(StatusCode::BAD_REQUEST, "This address takes WebSocket connections."));
            }
            let key = parts.headers.get(header::SEC_WEBSOCKET_KEY).map(|k| k.as_bytes().trim_ascii()).unwrap_or_default();
            if base64::engine::general_purpose::STANDARD.decode(key).map_or(0, |k| k.len()) != 16 {
                return Err(refused(StatusCode::BAD_REQUEST, "Sec-WebSocket-Key isn't valid."));
            }
            Some(accept_for(key))
        };
        if parts.headers.get(header::SEC_WEBSOCKET_VERSION).map(|v| v.as_bytes().trim_ascii()) != Some(b"13") {
            // RFC 6455 §4.4. 426 needs an Upgrade header, which HTTP/2 hasn't.
            let mut r = refused(if h2 { StatusCode::BAD_REQUEST } else { StatusCode::UPGRADE_REQUIRED }, "WebSocket version 13 is needed.");
            r.headers_mut().insert(header::SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
            if !h2 {
                r.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
                r.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            }
            return Err(r);
        }
        let deflate = agree_deflate(&parts.headers).map_err(|()| refused(StatusCode::BAD_REQUEST, "Sec-WebSocket-Extensions isn't valid."))?;
        let on_upgrade = parts.extensions.remove::<OnUpgrade>().ok_or_else(|| refused(StatusCode::BAD_REQUEST, "This connection can't become a WebSocket."))?;
        let protocol = lists(&parts.headers, header::SEC_WEBSOCKET_PROTOCOL, protocol).then_some(protocol);
        Ok(Handshake { on_upgrade, accept, protocol, deflate })
    }

    /// The answer that opens the WebSocket; `session` then runs with it,
    /// taking messages of at most `most` bytes.
    pub fn open<F>(self, most: usize, session: impl FnOnce(Socket<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>>) -> F + Send + 'static) -> Response
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let deflate = self.deflate.as_ref().map(|d| d.window);
        let on_upgrade = self.on_upgrade;
        tokio::spawn(async move {
            if let Ok(io) = on_upgrade.await {
                session(Socket::new(hyper_util::rt::TokioIo::new(io), deflate, most)).await;
            }
        });
        let mut r = Response::new(Body::empty());
        let h = r.headers_mut();
        if let Some(a) = self.accept.and_then(|a| HeaderValue::try_from(a).ok()) {
            h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            h.insert(header::SEC_WEBSOCKET_ACCEPT, a);
            *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        }
        let h = r.headers_mut();
        if let Some(p) = self.protocol {
            h.insert(header::SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(p));
        }
        if let Some(d) = self.deflate.and_then(|d| HeaderValue::try_from(d.answer).ok()) {
            h.insert(header::SEC_WEBSOCKET_EXTENSIONS, d);
        }
        r
    }
}

/// `Sec-WebSocket-Accept` (RFC 6455 §4.2.2), which names SHA-1.
fn accept_for(key: &[u8]) -> String {
    let mut c = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    c.update(key);
    c.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(c.finish())
}

/// The extensions a header offers: names, each with its parameters
/// (RFC 6455 §9.1). `None` where it isn't valid.
#[allow(clippy::type_complexity)]
fn extensions(v: &str) -> Option<Vec<(String, Vec<(String, Option<String>)>)>> {
    fn token(s: &str) -> Option<(&str, &str)> {
        let s = s.trim_start_matches([' ', '\t']);
        let end = s.bytes().position(|b| !(b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))).unwrap_or(s.len());
        (end > 0).then(|| (&s[..end], s[end..].trim_start_matches([' ', '\t'])))
    }
    let mut out = vec![];
    let mut rest = v.trim_matches([' ', '\t']);
    loop {
        // RFC 9110 §5.6.1: empty list elements are allowed.
        while let Some(r) = rest.strip_prefix(',') {
            rest = r.trim_start_matches([' ', '\t']);
        }
        if rest.is_empty() {
            return Some(out);
        }
        let (name, mut r) = token(rest)?;
        let mut params = vec![];
        while let Some(p) = r.strip_prefix(';') {
            let (key, after) = token(p)?;
            r = after;
            let mut value = None;
            if let Some(v) = r.strip_prefix('=') {
                let v = v.trim_start_matches([' ', '\t']);
                // A quoted value is a token once unquoted.
                let (v, after) = match v.strip_prefix('"') {
                    Some(q) => {
                        let (inner, after) = q.split_once('"')?;
                        token(inner).filter(|(t, rest)| rest.is_empty() && t.len() == inner.len())?;
                        (inner, after.trim_start_matches([' ', '\t']))
                    }
                    None => token(v)?,
                };
                value = Some(v.to_string());
                r = after;
            }
            params.push((key.to_ascii_lowercase(), value));
        }
        if !r.is_empty() && !r.starts_with(',') {
            return None;
        }
        out.push((name.to_ascii_lowercase(), params));
        rest = r;
    }
}

/// The answer to the first offer of permessage-deflate that can be taken
/// (RFC 7692 §7); `Err` for a header that isn't valid.
fn agree_deflate(headers: &HeaderMap) -> Result<Option<Deflate>, ()> {
    let mut agreed = None;
    for v in headers.get_all(header::SEC_WEBSOCKET_EXTENSIONS) {
        for (name, params) in extensions(v.to_str().map_err(|_| ())?).ok_or(())? {
            if agreed.is_none() && name == DEFLATE {
                agreed = answer_offer(&params);
            }
        }
    }
    Ok(agreed)
}

/// The answer to one offer, unless it must be declined.
fn answer_offer(params: &[(String, Option<String>)]) -> Option<Deflate> {
    // Decimal, without leading zeroes, 8 to 15 (§7.1.2).
    let bits = |v: &str| (8..=15u8).find(|n| n.to_string() == v);
    let mut answer = format!("{DEFLATE}; client_no_context_takeover; server_no_context_takeover");
    let mut window = MAX_WINDOW;
    for (i, (key, value)) in params.iter().enumerate() {
        if params[..i].iter().any(|(k, _)| k == key) {
            return None;
        }
        match (key.as_str(), value) {
            ("client_no_context_takeover" | "server_no_context_takeover" | "client_max_window_bits", None) => {}
            // A hint: our window takes any.
            ("client_max_window_bits", Some(v)) => {
                bits(v)?;
            }
            // Taking the offer means saying so. Not 8: zlib compresses with
            // 512 bytes when asked for 256, and flate2 refuses it.
            ("server_max_window_bits", Some(v)) => {
                window = bits(v).filter(|b| *b >= 9)?;
                answer.push_str(&format!("; server_max_window_bits={window}"));
            }
            _ => return None,
        }
    }
    Some(Deflate { answer, window })
}

// --------------------------------------------------------------------- frames

/// Why the connection is failed (RFC 6455 §7.1.7).
#[derive(Debug, PartialEq, Eq)]
pub struct Fail(pub u16, pub &'static str);

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Text(String),
    Binary,
    Ping(Vec<u8>),
    /// The client's Close, with its code.
    Close(Option<u16>),
}

/// A frame whose payload is being read.
struct Frame {
    opcode: u8,
    fin: bool,
    left: usize,
    mask: [u8; 4],
}

/// A data message being put together.
struct Partial {
    text: bool,
    data: Vec<u8>,
    /// Its payload as sent, compressed or not.
    wire: usize,
    inflate: Option<flate2::Decompress>,
}

/// Turns what a client sends into messages. Everything read stays here
/// between calls, so a read that is given up loses nothing.
struct Decoder {
    buf: BytesMut,
    deflate: bool,
    most: usize,
    frame: Option<Frame>,
    message: Option<Partial>,
    /// A control frame's payload, at most 125 bytes.
    control: Vec<u8>,
}

impl Decoder {
    fn new(deflate: bool, most: usize) -> Decoder {
        Decoder { buf: BytesMut::new(), deflate, most, frame: None, message: None, control: vec![] }
    }

    /// Whether a frame or message has begun and isn't complete.
    fn midway(&self) -> bool {
        self.frame.is_some() || self.message.is_some() || !self.buf.is_empty()
    }

    /// The next frame's header, once all of it is there.
    fn header(&mut self) -> Result<bool, Fail> {
        let b = &self.buf[..];
        let (Some(b0), Some(b1)) = (b.first(), b.get(1)) else { return Ok(false) };
        let (fin, rsv1, opcode) = (b0 & 0x80 != 0, b0 & 0x40 != 0, b0 & 0x0f);
        let short = (b1 & 0x7f) as usize;
        let control = opcode & 0x8 != 0;
        if b0 & 0x30 != 0 || (rsv1 && !(self.deflate && matches!(opcode, 1 | 2))) {
            return Err(Fail(PROTOCOL, "Reserved bits set"));
        }
        if !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) {
            return Err(Fail(PROTOCOL, "Unknown opcode"));
        }
        if b1 & 0x80 == 0 {
            return Err(Fail(PROTOCOL, "Client frames must be masked"));
        }
        if control && (!fin || short > 125) {
            return Err(Fail(PROTOCOL, "Control frames are whole and at most 125 bytes"));
        }
        if !control && (opcode == 0) != self.message.is_some() {
            return Err(Fail(PROTOCOL, "Fragments out of order"));
        }
        let ext = match short {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        if b.len() < 2 + ext + 4 {
            return Ok(false);
        }
        let len = if ext == 0 { short as u64 } else { b[2..2 + ext].iter().fold(0u64, |n, x| n << 8 | *x as u64) };
        if (ext == 2 && len < 126) || (ext == 8 && (len <= 0xffff || len >> 63 != 0)) {
            return Err(Fail(PROTOCOL, "Length not in its shortest form"));
        }
        let mut mask = [0u8; 4];
        mask.copy_from_slice(&b[2 + ext..6 + ext]);
        if !control {
            let m = self.message.get_or_insert_with(|| Partial { text: opcode == 1, data: vec![], wire: 0, inflate: rsv1.then(|| flate2::Decompress::new(false)) });
            // Data that doesn't compress grows by 5 bytes in each block
            // (RFC 1951 §3.2.4), and a block may be small.
            let most = if m.inflate.is_some() { self.most + self.most / 100 + 1024 } else { self.most };
            if len > (most - m.wire.min(most)) as u64 {
                return Err(Fail(TOO_BIG, "Message too big"));
            }
            m.wire += len as usize;
        }
        self.buf.advance(6 + ext);
        self.frame = Some(Frame { opcode, fin, left: len as usize, mask });
        Ok(true)
    }

    /// What the bytes read so far amount to; `None`: more are needed.
    fn next_event(&mut self) -> Result<Option<Event>, Fail> {
        loop {
            if self.frame.is_none() && !self.header()? {
                return Ok(None);
            }
            let Some(f) = &mut self.frame else { return Ok(None) };
            let n = f.left.min(self.buf.len());
            let mut part = self.buf.split_to(n);
            for (i, b) in part.iter_mut().enumerate() {
                *b ^= f.mask[i % 4];
            }
            f.mask.rotate_left(n % 4);
            f.left -= n;
            let (opcode, fin, whole) = (f.opcode, f.fin, f.left == 0);
            if opcode & 0x8 != 0 {
                self.control.extend_from_slice(&part);
            } else if let Some(m) = &mut self.message {
                m.take(&part, self.most)?;
            }
            if !whole {
                return Ok(None);
            }
            self.frame = None;
            match opcode {
                8 => return close_of(&std::mem::take(&mut self.control)).map(|c| Some(Event::Close(c))),
                9 => return Ok(Some(Event::Ping(std::mem::take(&mut self.control)))),
                10 => self.control.clear(),
                _ if fin => {
                    let Some(mut m) = self.message.take() else { return Ok(None) };
                    if m.inflate.is_some() {
                        m.take(&FLUSH_TAIL, self.most)?;
                    }
                    if !m.text {
                        return Ok(Some(Event::Binary));
                    }
                    return String::from_utf8(m.data).map(|t| Some(Event::Text(t))).map_err(|_| Fail(INVALID_DATA, "Text isn't UTF-8"));
                }
                _ => {}
            }
        }
    }
}

impl Partial {
    fn take(&mut self, part: &[u8], most: usize) -> Result<(), Fail> {
        match &mut self.inflate {
            Some(z) => inflate(z, part, &mut self.data, most),
            None => {
                self.data.extend_from_slice(part);
                Ok(())
            }
        }
    }
}

/// Inflates `input` onto `out`, stopping as soon as it's longer than `most`.
fn inflate(z: &mut flate2::Decompress, mut input: &[u8], out: &mut Vec<u8>, most: usize) -> Result<(), Fail> {
    let bad = Fail(INVALID_DATA, "Compressed data isn't valid");
    let mut chunk = [0u8; 8192];
    loop {
        let (was_in, was_out) = (z.total_in(), z.total_out());
        let status = z.decompress(input, &mut chunk, flate2::FlushDecompress::None).map_err(|_| Fail(bad.0, bad.1))?;
        let (used, made) = ((z.total_in() - was_in) as usize, (z.total_out() - was_out) as usize);
        input = &input[used..];
        if out.len() + made > most {
            return Err(Fail(TOO_BIG, "Message too big"));
        }
        out.extend_from_slice(&chunk[..made]);
        // Another block may follow a final one (RFC 7692 §7.2.3.4).
        if status == flate2::Status::StreamEnd {
            z.reset(false);
        }
        if input.is_empty() && made < chunk.len() {
            return Ok(());
        }
        if used == 0 && made == 0 {
            return Err(bad);
        }
    }
}

/// A Close frame's code (RFC 6455 §5.5.1, §7.4).
fn close_of(payload: &[u8]) -> Result<Option<u16>, Fail> {
    let [a, b, reason @ ..] = payload else {
        return if payload.is_empty() { Ok(None) } else { Err(Fail(PROTOCOL, "Close code cut short")) };
    };
    let code = u16::from_be_bytes([*a, *b]);
    if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(Fail(PROTOCOL, "Close code not allowed"));
    }
    if std::str::from_utf8(reason).is_err() {
        return Err(Fail(INVALID_DATA, "Close reason isn't UTF-8"));
    }
    Ok(Some(code))
}

/// One unmasked frame, whole.
fn frame(b0: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + 10);
    f.push(b0);
    match payload.len() {
        n if n < 126 => f.push(n as u8),
        n if n <= 0xffff => {
            f.push(126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(payload);
    f
}

/// `text` compressed as one message (RFC 7692 §7.2.1), where that's shorter.
fn deflated(text: &[u8], window: u8) -> Option<Vec<u8>> {
    let mut z = flate2::Compress::new_with_window_bits(flate2::Compression::fast(), false, window);
    let mut out = Vec::with_capacity(text.len() / 4 + 64);
    loop {
        z.compress_vec(&text[z.total_in() as usize..], &mut out, flate2::FlushCompress::Sync).ok()?;
        // Room left over: the flush is complete.
        if z.total_in() as usize == text.len() && out.len() < out.capacity() {
            break;
        }
        if out.len() >= text.len() {
            return None;
        }
        out.reserve(out.capacity().max(64));
    }
    let len = out.strip_suffix(&FLUSH_TAIL)?.len();
    out.truncate(len);
    (len < text.len()).then_some(out)
}

fn text_frame(text: String, deflate: Option<u8>) -> Vec<u8> {
    match deflate.and_then(|window| deflated(text.as_bytes(), window)) {
        Some(z) => frame(0xc1, &z),
        None => frame(0x81, text.as_bytes()),
    }
}

// --------------------------------------------------------------------- socket

/// What `Socket::recv` came back with.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    Text(String),
    Binary,
    /// To be answered with `pong`.
    Ping(Vec<u8>),
    /// Nothing for a while: `ping` it.
    Quiet,
    /// The client is closing, to be answered with `close`.
    Close(Option<u16>),
    /// It broke the protocol, or a limit: to be told with `close`.
    Bad(Fail),
    /// The connection is gone.
    Gone,
}

/// The server's end of an open WebSocket.
pub struct Socket<S> {
    io: S,
    decoder: Decoder,
    /// The window to compress with, where compression was agreed.
    deflate: Option<u8>,
    /// When something was last read or written.
    active: Instant,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Socket<S> {
    pub fn new(io: S, deflate: Option<u8>, most: usize) -> Socket<S> {
        Socket { io, decoder: Decoder::new(deflate.is_some(), most), deflate, active: Instant::now() }
    }

    /// The next thing the client sent. Only reads, and may be given up at
    /// any point (`select!`): what was read is kept for the next call.
    pub async fn recv(&mut self) -> Incoming {
        loop {
            match self.decoder.next_event() {
                Ok(Some(Event::Text(t))) => return Incoming::Text(t),
                Ok(Some(Event::Binary)) => return Incoming::Binary,
                Ok(Some(Event::Ping(p))) => return Incoming::Ping(p),
                Ok(Some(Event::Close(c))) => return Incoming::Close(c),
                Ok(None) => {}
                Err(f) => return Incoming::Bad(f),
            }
            let midway = self.decoder.midway();
            self.decoder.buf.reserve(CHUNK);
            match tokio::time::timeout_at(self.active + if midway { READ_STALL } else { QUIET }, self.io.read_buf(&mut self.decoder.buf)).await {
                Ok(Ok(n)) if n > 0 => self.active = Instant::now(),
                Ok(_) => return Incoming::Gone,
                Err(_) if midway => return Incoming::Bad(Fail(POLICY, "Message took too long")),
                Err(_) => return Incoming::Quiet,
            }
        }
    }

    /// Writes `data` as fast as the client takes it, giving up once it
    /// takes nothing for `stall`.
    async fn write(&mut self, mut data: &[u8], stall: Duration) -> std::io::Result<()> {
        let late = |_| std::io::Error::from(std::io::ErrorKind::TimedOut);
        while !data.is_empty() {
            let n = tokio::time::timeout(stall, self.io.write(&data[..data.len().min(CHUNK)])).await.map_err(late)??;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            data = &data[n..];
        }
        tokio::time::timeout(stall, self.io.flush()).await.map_err(late)??;
        self.active = Instant::now();
        Ok(())
    }

    pub async fn send(&mut self, text: String) -> std::io::Result<()> {
        let deflate = self.deflate.filter(|_| text.len() >= COMPRESS_FROM);
        let f = if deflate.is_some() && text.len() > COMPRESS_APART {
            tokio::task::spawn_blocking(move || text_frame(text, deflate)).await.map_err(std::io::Error::other)?
        } else {
            text_frame(text, deflate)
        };
        self.write(&f, WRITE_STALL).await
    }

    pub async fn ping(&mut self) -> std::io::Result<()> {
        self.write(&frame(0x89, b""), WRITE_STALL).await
    }

    pub async fn pong(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.write(&frame(0x8a, payload), WRITE_STALL).await
    }

    /// Sends a Close (with no code: `None`, as an answer to one without)
    /// and ends the connection. What the client still sends is read and
    /// dropped for a moment, so it gets the Close rather than a reset.
    pub async fn close(mut self, code: Option<u16>, reason: &str) {
        let mut payload = code.map(|c| c.to_be_bytes().to_vec()).unwrap_or_default();
        if code.is_some() {
            payload.extend_from_slice(reason.as_bytes());
        }
        let _ = tokio::time::timeout(CLOSING, async {
            self.write(&frame(0x88, &payload), CLOSING).await?;
            self.io.shutdown().await?;
            let mut dropped = [0u8; 4096];
            while self.io.read(&mut dropped).await? > 0 {}
            std::io::Result::Ok(())
        })
        .await;
    }
}

#[cfg(test)]
#[path = "websocket_tests.rs"]
mod tests;
