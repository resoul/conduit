use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::native::crypto::{encode_base64, fill_random_bytes};
use crate::native::tls::crypto::{Zeroize, Zeroizing};
use crate::native::tls::roots::RootSource;
use crate::native::tls::{TlsConfig, TlsStream, VerifyMode};
use crate::native::url::percent_decode;
use crate::vm::value::{Obj, SCHEMA_MAIL_CLIENT, SCHEMA_MAIL_ERROR, StructData};

pub const MAIL_CONNECT: u8 = 0;
pub const MAIL_SEND: u8 = 1;
pub const MAIL_CLOSE: u8 = 2;
pub const MAIL_RENDER_HTML: u8 = 3;
pub const MAIL_RENDER_TEXT: u8 = 4;

const DEFAULT_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_MAX_MESSAGE_BYTES: usize = 10 * 1024 * 1024;
const MAX_REPLY_LINE_BYTES: usize = 1000;
const MAX_REPLY_LINES: usize = 100;
const MAX_RECIPIENTS: usize = 100;
const MAX_ATTACHMENTS: usize = 32;
const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailErr {
    pub kind: String,
    pub message: String,
    pub stage: String,
    pub smtp_code: i64,
}

impl MailErr {
    pub fn new(
        kind: impl Into<String>,
        message: impl Into<String>,
        stage: impl Into<String>,
        smtp_code: i64,
    ) -> Self {
        Self {
            kind: kind.into(),
            message: message.into(),
            stage: stage.into(),
            smtp_code,
        }
    }

    pub fn into_obj(self) -> Obj {
        make_mail_error(&self.kind, self.message, &self.stage, self.smtp_code)
    }
}

pub fn make_mail_error(kind: &str, message: impl Into<String>, stage: &str, smtp_code: i64) -> Obj {
    let mut s = StructData::new(SCHEMA_MAIL_ERROR, 1, 3);
    s.set_scalar(0, smtp_code as u64);
    s.set_obj(0, Obj::str(kind));
    s.set_obj(1, Obj::str(message));
    s.set_obj(2, Obj::str(stage));
    Obj::Record(Arc::new(s))
}

pub fn make_mail_client(id: u64) -> Obj {
    let mut s = StructData::new(SCHEMA_MAIL_CLIENT, 1, 0);
    s.set_scalar(0, id);
    Obj::Record(Arc::new(s))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub email: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub content_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub from: Option<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub reply_to: Vec<Address>,
    pub subject: String,
    pub text: Option<String>,
    pub html: Option<String>,
    pub attachments: Vec<Attachment>,
}

#[derive(Clone)]
struct MailConfig {
    host: String,
    port: u16,
    tls_mode: TlsMode,
    username: Option<String>,
    password: Option<String>,
    timeout: Duration,
    max_message_bytes: usize,
    helo: String,
    verify: VerifyMode,
    ca_file: Option<String>,
    ssl_pins: Vec<[u8; 32]>,
}

impl Drop for MailConfig {
    fn drop(&mut self) {
        if let Some(u) = self.username.take() {
            let mut bytes = u.into_bytes();
            bytes.zeroize();
        }
        if let Some(p) = self.password.take() {
            let mut bytes = p.into_bytes();
            bytes.zeroize();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsMode {
    Implicit,
    StartTls,
    None,
}

fn invalid_config(message: impl Into<String>) -> MailErr {
    MailErr::new("invalid_config", message, "connect", 0)
}

fn parse_mail_url(raw: &str) -> Result<MailConfig, MailErr> {
    let (scheme, rest) = if let Some(r) = raw.strip_prefix("smtp://") {
        ("smtp", r)
    } else if let Some(r) = raw.strip_prefix("smtps://") {
        ("smtps", r)
    } else {
        return Err(invalid_config(
            "SMTP URL must start with smtp:// or smtps://",
        ));
    };
    if raw.bytes().any(|b| b.is_ascii_control()) || rest.contains('#') {
        return Err(invalid_config(
            "SMTP URL contains an unsupported control character or fragment",
        ));
    }
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    if authority.is_empty() || authority.contains('/') {
        return Err(invalid_config(
            "SMTP URL must contain a host and cannot contain a path",
        ));
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (username, password) = if let Some(userinfo) = userinfo {
        let Some((u, p)) = userinfo.split_once(':') else {
            return Err(invalid_config(
                "SMTP credentials must use user:password@host",
            ));
        };
        let u = decode_url_component(u)
            .map_err(|_| invalid_config("Invalid SMTP username encoding"))?;
        let p = decode_url_component(p)
            .map_err(|_| invalid_config("Invalid SMTP password encoding"))?;
        if u.is_empty() {
            return Err(invalid_config("SMTP username cannot be empty"));
        }
        (Some(u), Some(p))
    } else {
        (None, None)
    };
    let (host, port) = parse_host_port(hostport, if scheme == "smtps" { 465 } else { 587 })?;

    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut max_message_bytes = DEFAULT_MAX_MESSAGE_BYTES;
    let mut helo = "localhost".to_string();
    let mut starttls_none = false;
    let mut verify = VerifyMode::VerifyFull;
    let mut ca_file = None;
    let mut ssl_pins = Vec::new();
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((key, value)) = pair.split_once('=') else {
                return Err(invalid_config("Invalid SMTP URL query parameter"));
            };
            match key {
                "timeout_ms" => {
                    timeout_ms = value
                        .parse::<u64>()
                        .map_err(|_| invalid_config("Invalid timeout_ms"))?;
                    if timeout_ms == 0 || timeout_ms > 300_000 {
                        return Err(invalid_config("timeout_ms must be between 1 and 300000"));
                    }
                }
                "max_message_bytes" => {
                    max_message_bytes = value
                        .parse::<usize>()
                        .map_err(|_| invalid_config("Invalid max_message_bytes"))?;
                    if !(1024..=100 * 1024 * 1024).contains(&max_message_bytes) {
                        return Err(invalid_config(
                            "max_message_bytes must be between 1024 and 104857600",
                        ));
                    }
                }
                "helo" => {
                    helo = decode_url_component(value)
                        .map_err(|_| invalid_config("Invalid HELO encoding"))?;
                    if !valid_helo(&helo) {
                        return Err(invalid_config("Invalid HELO/EHLO name"));
                    }
                }
                "starttls" if scheme == "smtp" => match value {
                    "none" => starttls_none = true,
                    "required" => starttls_none = false,
                    _ => return Err(invalid_config("starttls must be required or none")),
                },
                "starttls" => return Err(invalid_config("starttls is not valid for smtps://")),
                "tls_verify" => {
                    verify = match value {
                        "full" => VerifyMode::VerifyFull,
                        "ca" => VerifyMode::VerifyCa,
                        _ => return Err(invalid_config("tls_verify must be full or ca")),
                    };
                }
                "ca_file" => {
                    let decoded = decode_url_component(value)
                        .map_err(|_| invalid_config("Invalid ca_file encoding"))?;
                    if decoded.is_empty() {
                        return Err(invalid_config("ca_file cannot be empty"));
                    }
                    ca_file = Some(decoded);
                }
                "sslpin" => {
                    let decoded = decode_url_component(value)
                        .map_err(|_| invalid_config("Invalid sslpin encoding"))?;
                    let pin = crate::native::tls::verify::parse_sha256_pin(&decoded)
                        .map_err(|_| invalid_config("Invalid SHA-256 certificate pin"))?;
                    ssl_pins.push(pin);
                }
                _ => return Err(invalid_config("Unsupported SMTP URL query option")),
            }
        }
    }
    let tls_mode = if scheme == "smtps" {
        TlsMode::Implicit
    } else if starttls_none {
        TlsMode::None
    } else {
        TlsMode::StartTls
    };
    if tls_mode == TlsMode::None && !crate::native::tls::is_loopback_host(&host) {
        return Err(invalid_config(
            "starttls=none is restricted to loopback hosts",
        ));
    }
    if tls_mode == TlsMode::None && password.is_some() {
        return Err(invalid_config("SMTP credentials require TLS"));
    }
    Ok(MailConfig {
        host,
        port,
        tls_mode,
        username,
        password,
        timeout: Duration::from_millis(timeout_ms),
        max_message_bytes,
        helo,
        verify,
        ca_file,
        ssl_pins,
    })
}

fn decode_url_component(s: &str) -> Result<String, ()> {
    percent_decode(s, false).map_err(|_| ())
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), MailErr> {
    let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err(invalid_config("Unclosed IPv6 host bracket"));
        };
        let host = &bracketed[..end];
        let tail = &bracketed[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(invalid_config("Malformed SMTP host and port"));
        };
        (host, port)
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        if host.contains(':') {
            return Err(invalid_config(
                "IPv6 SMTP hosts must be enclosed in brackets",
            ));
        }
        (host, parse_port(port)?)
    } else {
        (hostport, default_port)
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(invalid_config("Invalid SMTP host"));
    }
    Ok((host.to_string(), port))
}

fn parse_port(raw: &str) -> Result<u16, MailErr> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| invalid_config("Invalid SMTP port"))?;
    if port == 0 {
        return Err(invalid_config("SMTP port must be greater than zero"));
    }
    Ok(port)
}

fn valid_helo(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'))
}

enum MailStream {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Read for MailStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for MailStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Clone)]
struct SmtpReply {
    code: u16,
    lines: Vec<String>,
}

impl SmtpReply {
    fn text(&self) -> String {
        self.lines
            .iter()
            .map(|line| line.get(4..).unwrap_or("").trim())
            .collect::<Vec<_>>()
            .join("; ")
    }
    fn has_capability(&self, name: &str) -> bool {
        self.lines.iter().any(|line| {
            let text = line.get(4..).unwrap_or("").trim();
            text.split_ascii_whitespace()
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case(name))
        })
    }
    fn auth_mechanisms(&self) -> Vec<String> {
        let mut out = Vec::new();
        for line in &self.lines {
            let text = line.get(4..).unwrap_or("").trim();
            let mut words = text.split_ascii_whitespace();
            let Some(first) = words.next() else {
                continue;
            };
            let first_upper = first.to_ascii_uppercase();
            if first_upper == "AUTH" {
                out.extend(words.map(|w| w.to_ascii_uppercase()));
            } else if let Some(v) = first_upper.strip_prefix("AUTH=") {
                out.push(v.to_string());
                out.extend(words.map(|w| w.to_ascii_uppercase()));
            }
        }
        out
    }
    fn size_limit(&self) -> Option<usize> {
        self.lines.iter().find_map(|line| {
            let text = line.get(4..)?.trim();
            let mut words = text.split_ascii_whitespace();
            if !words.next()?.eq_ignore_ascii_case("SIZE") {
                return None;
            }
            words.next()?.parse().ok()
        })
    }
    fn supports_size(&self) -> bool {
        self.lines.iter().any(|line| {
            line.get(4..)
                .unwrap_or("")
                .trim()
                .split_ascii_whitespace()
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("SIZE"))
        })
    }
}

type MailConn = SmtpSession<MailStream>;

struct SmtpSession<S> {
    stream: Option<S>,
    config: MailConfig,
    default_from: Option<Address>,
    ehlo_caps: SmtpReply,
    broken: bool,
    secured: bool,
}

impl SmtpSession<MailStream> {
    fn open(config: MailConfig, default_from: Option<Address>) -> Result<Self, MailErr> {
        if let Some(addr) = &default_from {
            validate_address(addr, "connect")?;
        }
        let started = Instant::now();
        let addrs = if let Ok(ip) = config.host.parse::<std::net::IpAddr>() {
            vec![std::net::SocketAddr::new(ip, config.port)]
        } else {
            let host = config.host.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result = (host.as_str(), 0)
                    .to_socket_addrs()
                    .map(|it| it.collect::<Vec<_>>());
                let _ = tx.send(result);
            });
            rx.recv_timeout(config.timeout)
                .map_err(|_| MailErr::new("timeout", "SMTP DNS lookup timed out", "connect", 0))?
                .map_err(|e| {
                    MailErr::new(
                        "dns",
                        format!("SMTP DNS lookup failed: {}", e),
                        "connect",
                        0,
                    )
                })?
        };
        if addrs.is_empty() {
            return Err(MailErr::new(
                "dns",
                "SMTP host resolved to no addresses",
                "connect",
                0,
            ));
        }
        if config.tls_mode == TlsMode::None && addrs.iter().any(|addr| !addr.ip().is_loopback()) {
            return Err(invalid_config(
                "starttls=none resolved to a non-loopback address",
            ));
        }
        let mut tcp = None;
        let mut last_error = None;
        for addr in addrs {
            let remaining = config.timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(
                &std::net::SocketAddr::new(addr.ip(), config.port),
                remaining,
            ) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            let e = last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "connection timed out".to_string());
            let kind = if started.elapsed() >= config.timeout {
                "timeout"
            } else {
                "connect"
            };
            MailErr::new(
                kind,
                format!("SMTP TCP connection failed: {}", e),
                "connect",
                0,
            )
        })?;
        let _ = tcp.set_read_timeout(Some(config.timeout));
        let _ = tcp.set_write_timeout(Some(config.timeout));
        let _ = tcp.set_nodelay(true);
        let secured = config.tls_mode == TlsMode::Implicit;
        let stream = if secured {
            MailStream::Tls(Box::new(
                make_tls(tcp, &config).map_err(|e| MailErr::new("tls", e, "connect", 0))?,
            ))
        } else {
            MailStream::Tcp(tcp)
        };
        Self::open_with_upgrader(
            stream,
            config,
            default_from,
            secured,
            reject_pending_plaintext_stream,
            |old, cfg| {
                let MailStream::Tcp(tcp) = old else {
                    return Err(MailErr::new(
                        "tls",
                        "Unexpected SMTP transport before STARTTLS",
                        "starttls",
                        0,
                    ));
                };
                Ok(MailStream::Tls(Box::new(
                    make_tls(tcp, cfg).map_err(|e| MailErr::new("tls", e, "starttls", 0))?,
                )))
            },
        )
    }
}

impl<S: Read> SmtpSession<S> {
    fn stream(&mut self, stage: &str) -> Result<&mut S, MailErr> {
        self.stream
            .as_mut()
            .ok_or_else(|| MailErr::new("closed", "SMTP connection is closed", stage, 0))
    }

    fn io_error(&mut self, stage: &str, e: io::Error) -> MailErr {
        self.broken = true;
        let kind = if matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            "timeout"
        } else {
            "connect"
        };
        MailErr::new(kind, format!("SMTP I/O failed: {}", e), stage, 0)
    }

    fn read_line(&mut self, stage: &str) -> Result<String, MailErr> {
        let mut bytes = Vec::with_capacity(128);
        loop {
            let mut byte = [0u8; 1];
            let n = self
                .stream(stage)?
                .read(&mut byte)
                .map_err(|e| self.io_error(stage, e))?;
            if n == 0 {
                self.broken = true;
                return Err(MailErr::new(
                    "connect",
                    "SMTP server closed the connection",
                    stage,
                    0,
                ));
            }
            bytes.push(byte[0]);
            if bytes.len() > MAX_REPLY_LINE_BYTES {
                self.broken = true;
                return Err(MailErr::new(
                    "smtp_rejected",
                    "SMTP reply line exceeded the size limit",
                    stage,
                    0,
                ));
            }
            if bytes.ends_with(b"\r\n") {
                break;
            }
            if byte[0] == b'\n' {
                self.broken = true;
                return Err(MailErr::new(
                    "smtp_rejected",
                    "Malformed SMTP reply line ending",
                    stage,
                    0,
                ));
            }
        }
        bytes.truncate(bytes.len() - 2);
        if bytes.iter().any(|b| *b < 0x20 && *b != b'\t' || *b == 0x7f) {
            self.broken = true;
            return Err(MailErr::new(
                "smtp_rejected",
                "SMTP reply contained control characters",
                stage,
                0,
            ));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_reply(&mut self, stage: &str) -> Result<SmtpReply, MailErr> {
        let mut lines = Vec::new();
        let mut expected = None;
        loop {
            if lines.len() >= MAX_REPLY_LINES {
                self.broken = true;
                return Err(MailErr::new(
                    "smtp_rejected",
                    "SMTP reply contained too many lines",
                    stage,
                    0,
                ));
            }
            let line = self.read_line(stage)?;
            if line.len() < 4
                || !line.as_bytes()[..3].iter().all(|b| b.is_ascii_digit())
                || !matches!(line.as_bytes()[3], b'-' | b' ')
            {
                self.broken = true;
                return Err(MailErr::new(
                    "smtp_rejected",
                    "Malformed SMTP response code",
                    stage,
                    0,
                ));
            }
            let code = line[..3].parse::<u16>().unwrap_or(0);
            if expected.is_some_and(|prev| prev != code) {
                self.broken = true;
                return Err(MailErr::new(
                    "smtp_rejected",
                    "Inconsistent multiline SMTP response",
                    stage,
                    0,
                ));
            }
            expected = Some(code);
            let done = line.as_bytes()[3] == b' ';
            lines.push(line);
            if done {
                return Ok(SmtpReply { code, lines });
            }
        }
    }
}

impl<S: Read + Write> SmtpSession<S> {
    fn open_with_upgrader<P, F>(
        stream: S,
        config: MailConfig,
        default_from: Option<Address>,
        secured_initial: bool,
        mut check_pending: P,
        mut upgrade_tls: F,
    ) -> Result<Self, MailErr>
    where
        P: FnMut(&mut S) -> Result<(), MailErr>,
        F: FnMut(S, &MailConfig) -> Result<S, MailErr>,
    {
        if let Some(addr) = &default_from {
            validate_address(addr, "connect")?;
        }
        let mut conn = Self {
            stream: Some(stream),
            config,
            default_from,
            ehlo_caps: SmtpReply {
                code: 0,
                lines: Vec::new(),
            },
            broken: false,
            secured: secured_initial,
        };
        conn.expect_code("greeting", 220)?;
        let mut caps = conn.ehlo()?;
        if conn.config.tls_mode == TlsMode::StartTls {
            if !caps.has_capability("STARTTLS") {
                return Err(MailErr::new(
                    "tls",
                    "SMTP server did not advertise required STARTTLS",
                    "starttls",
                    0,
                ));
            }
            let reply = conn.command("starttls", "STARTTLS")?;
            if reply.code != 220 {
                return Err(conn.smtp_error("tls", "starttls", reply));
            }
            {
                let st = conn.stream("starttls")?;
                check_pending(st)?;
            }
            let old = conn.stream.take().ok_or_else(|| {
                MailErr::new("closed", "SMTP connection is closed", "starttls", 0)
            })?;
            conn.stream = Some(upgrade_tls(old, &conn.config)?);
            conn.secured = true;
            caps = conn.ehlo()?;
        }
        conn.ehlo_caps = caps;
        if conn.config.username.is_some() || conn.config.password.is_some() {
            if !conn.secured {
                return Err(MailErr::new("auth", "SMTP AUTH requires TLS", "auth", 0));
            }
            let auth_caps = conn.ehlo_caps.clone();
            conn.authenticate(&auth_caps)?;
        }
        Ok(conn)
    }

    fn command(&mut self, stage: &str, command: &str) -> Result<SmtpReply, MailErr> {
        self.command_with_limit(stage, command, 510)
    }

    fn command_with_limit(
        &mut self,
        stage: &str,
        command: &str,
        max_len: usize,
    ) -> Result<SmtpReply, MailErr> {
        if command.len() > max_len || command.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(MailErr::new(
                "invalid_message",
                "SMTP command is invalid or too long",
                stage,
                0,
            ));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(command.len() + 2));
        bytes.extend_from_slice(command.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        if let Err(e) = self.stream(stage)?.write_all(&bytes) {
            return Err(self.io_error(stage, e));
        }
        if let Err(e) = self.stream(stage)?.flush() {
            return Err(self.io_error(stage, e));
        }
        self.read_reply(stage)
    }

    fn expect_code(&mut self, stage: &str, code: u16) -> Result<SmtpReply, MailErr> {
        let reply = self.read_reply(stage)?;
        if reply.code != code {
            return Err(self.smtp_error("smtp_rejected", stage, reply));
        }
        Ok(reply)
    }

    fn ehlo(&mut self) -> Result<SmtpReply, MailErr> {
        let helo = self.config.helo.clone();
        let reply = self.command("ehlo", &format!("EHLO {helo}"))?;
        if reply.code != 250 {
            return Err(self.smtp_error("smtp_rejected", "ehlo", reply));
        }
        Ok(reply)
    }

    fn authenticate(&mut self, caps: &SmtpReply) -> Result<(), MailErr> {
        let mechanisms = caps.auth_mechanisms();
        let username = Zeroizing::new(self.config.username.take().unwrap_or_default().into_bytes());
        let password = Zeroizing::new(self.config.password.take().unwrap_or_default().into_bytes());
        if mechanisms.iter().any(|m| m == "PLAIN") {
            let mut token = Zeroizing::new(Vec::with_capacity(username.len() + password.len() + 2));
            token.push(0);
            token.extend_from_slice(&username);
            token.push(0);
            token.extend_from_slice(&password);
            let encoded = Zeroizing::new(encode_base64(&token).into_bytes());
            let encoded_str = std::str::from_utf8(&encoded)
                .map_err(|_| MailErr::new("auth", "Invalid AUTH PLAIN encoding", "auth", 0))?;
            let mut reply = if encoded.len() <= 490 {
                let mut cmd = Zeroizing::new(Vec::with_capacity(11 + encoded.len()));
                cmd.extend_from_slice(b"AUTH PLAIN ");
                cmd.extend_from_slice(&encoded);
                let cmd_str = std::str::from_utf8(&cmd)
                    .map_err(|_| MailErr::new("auth", "Invalid AUTH PLAIN command", "auth", 0))?;
                let first = self.command_with_limit("auth", cmd_str, 12_288)?;
                if first.code == 334 {
                    self.command_with_limit("auth", encoded_str, 12_288)?
                } else {
                    first
                }
            } else {
                let first = self.command("auth", "AUTH PLAIN")?;
                if first.code != 334 {
                    return Err(auth_rejected(first));
                }
                self.command_with_limit("auth", encoded_str, 12_288)?
            };
            if reply.code != 235 {
                let _ = &mut reply;
                return Err(auth_rejected(reply));
            }
            return Ok(());
        }
        if mechanisms.iter().any(|m| m == "LOGIN") {
            let username_token = Zeroizing::new(encode_base64(&username).into_bytes());
            let password_token = Zeroizing::new(encode_base64(&password).into_bytes());
            let mut reply = self.command("auth", "AUTH LOGIN")?;
            if reply.code != 334 {
                return Err(auth_rejected(reply));
            }
            let user_str = std::str::from_utf8(&username_token)
                .map_err(|_| MailErr::new("auth", "Invalid AUTH LOGIN username", "auth", 0))?;
            reply = self.command_with_limit("auth", user_str, 12_288)?;
            if reply.code != 334 {
                return Err(auth_rejected(reply));
            }
            let pass_str = std::str::from_utf8(&password_token)
                .map_err(|_| MailErr::new("auth", "Invalid AUTH LOGIN password", "auth", 0))?;
            reply = self.command_with_limit("auth", pass_str, 12_288)?;
            if reply.code != 235 {
                return Err(auth_rejected(reply));
            }
            return Ok(());
        }
        Err(MailErr::new(
            "auth",
            "SMTP server offers no supported AUTH mechanism",
            "auth",
            0,
        ))
    }

    fn smtp_error(&self, kind: &str, stage: &str, reply: SmtpReply) -> MailErr {
        MailErr::new(
            kind,
            format!(
                "SMTP server returned {}: {}",
                reply.code,
                sanitize_server_text(&reply.text())
            ),
            stage,
            reply.code as i64,
        )
    }

    fn send_message(&mut self, message: &Message) -> Result<(), MailErr> {
        if self.broken || self.stream.is_none() {
            return Err(MailErr::new(
                "closed",
                "SMTP connection is not usable",
                "connect",
                0,
            ));
        }
        let from = message
            .from
            .as_ref()
            .or(self.default_from.as_ref())
            .cloned()
            .ok_or_else(|| {
                MailErr::new(
                    "invalid_message",
                    "Message requires a from address or default_from",
                    "mail_from",
                    0,
                )
            })?;
        let recipients = validate_message(message, &from)?;
        let estimated_bytes = estimated_encoded_size(message);
        if estimated_bytes > self.config.max_message_bytes {
            return Err(MailErr::new(
                "message_too_large",
                "Message exceeds max_message_bytes before MIME encoding",
                "data",
                0,
            ));
        }
        let mime = build_mime(message, &from, self.config.max_message_bytes)?;
        if mime.len() > self.config.max_message_bytes {
            return Err(MailErr::new(
                "message_too_large",
                "Encoded MIME message exceeds max_message_bytes",
                "data",
                0,
            ));
        }

        if self.ehlo_caps.size_limit().is_some_and(|limit| mime.len() > limit) {
            return Err(MailErr::new(
                "message_too_large",
                "Encoded MIME message exceeds the server SIZE limit",
                "data",
                0,
            ));
        }
        let mail_from = if self.ehlo_caps.supports_size() {
            format!("MAIL FROM:<{}> SIZE={}", from.email, mime.len())
        } else {
            format!("MAIL FROM:<{}>", from.email)
        };
        let reply = self.command("mail_from", &mail_from)?;
        if !(200..300).contains(&reply.code) {
            let err = self.smtp_error("smtp_rejected", "mail_from", reply);
            self.reset_after_rejection();
            return Err(err);
        }
        let mut rejected = Vec::new();
        for (index, address) in recipients.iter().enumerate() {
            let reply = self.command("rcpt_to", &format!("RCPT TO:<{}>", address.email))?;
            if !(200..300).contains(&reply.code) {
                rejected.push((index + 1, reply.code));
            }
        }
        if !rejected.is_empty() {
            let summary = rejected
                .iter()
                .map(|(n, code)| format!("recipient {}: {}", n, code))
                .collect::<Vec<_>>()
                .join(", ");
            self.reset_after_rejection();
            return Err(MailErr::new(
                "recipient_rejected",
                format!("SMTP rejected {}", summary),
                "rcpt_to",
                rejected[0].1 as i64,
            ));
        }
        let reply = self.command("data", "DATA")?;
        if reply.code != 354 {
            let err = self.smtp_error("smtp_rejected", "data", reply);
            self.reset_after_rejection();
            return Err(err);
        }
        if let Err(e) = self.write_data(&mime) {
            self.broken = true;
            return Err(e);
        }
        let reply = self.read_reply("data_end")?;
        if !(200..300).contains(&reply.code) {
            let err = self.smtp_error("smtp_rejected", "data_end", reply);
            self.reset_after_rejection();
            return Err(err);
        }
        Ok(())
    }

    fn write_data(&mut self, mime: &str) -> Result<(), MailErr> {
        let wire = dot_stuff_mime(mime);
        if let Err(e) = self.stream("data")?.write_all(&wire) {
            return Err(self.io_error("data", e));
        }
        if let Err(e) = self.stream("data")?.flush() {
            return Err(self.io_error("data", e));
        }
        Ok(())
    }

    fn reset_after_rejection(&mut self) {
        if self.broken {
            return;
        }
        match self.command("data", "RSET") {
            Ok(reply) if reply.code == 250 => {}
            _ => self.broken = true,
        }
    }

    fn close(&mut self) {
        if self.stream.is_none() {
            return;
        }
        if !self.broken {
            let _ = self.command("quit", "QUIT");
        }
        self.stream.take();
        self.broken = true;
    }
}

fn reject_pending_plaintext_stream(stream: &mut MailStream) -> Result<(), MailErr> {
    let MailStream::Tcp(tcp) = stream else {
        return Err(MailErr::new(
            "tls",
            "Expected a plain SMTP socket before STARTTLS",
            "starttls",
            0,
        ));
    };
    tcp.set_nonblocking(true).map_err(|e| {
        MailErr::new(
            "tls",
            format!("Cannot inspect STARTTLS input: {}", e),
            "starttls",
            0,
        )
    })?;
    let mut byte = [0u8; 1];
    let peek = tcp.peek(&mut byte);
    let restore = tcp.set_nonblocking(false);
    if let Err(e) = restore {
        return Err(MailErr::new(
            "tls",
            format!("Cannot restore SMTP socket mode: {}", e),
            "starttls",
            0,
        ));
    }
    match peek {
        Ok(0) => Ok(()),
        Ok(_) => Err(MailErr::new(
            "tls",
            "Unexpected plaintext bytes after STARTTLS response",
            "starttls",
            0,
        )),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(MailErr::new(
            "tls",
            format!("Cannot inspect STARTTLS input: {}", e),
            "starttls",
            0,
        )),
    }
}

fn make_tls(tcp: TcpStream, config: &MailConfig) -> Result<TlsStream<TcpStream>, String> {
    let mut tls = TlsConfig::new(&config.host);
    tls.verify = config.verify;
    tls.handshake_timeout = config.timeout;
    tls.pin_sha256 = config.ssl_pins.clone();
    if let Some(path) = &config.ca_file {
        tls.roots = RootSource::File(PathBuf::from(path));
    }
    crate::native::tls::connect(tcp, &tls).map_err(|e| format!("SMTP TLS handshake failed: {}", e))
}

type ClientSlot = Arc<Mutex<Option<MailConn>>>;
static CLIENTS: OnceLock<Mutex<HashMap<u64, ClientSlot>>> = OnceLock::new();
static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

fn clients() -> &'static Mutex<HashMap<u64, ClientSlot>> {
    CLIENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_client(conn: MailConn) -> u64 {
    let id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
    let slot = Arc::new(Mutex::new(Some(conn)));
    clients()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, slot);
    id
}

pub fn send_with_client(id: u64, message: &Message) -> Result<(), MailErr> {
    let slot = clients()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned()
        .ok_or_else(|| MailErr::new("closed", "SMTP client is closed", "connect", 0))?;
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let conn = guard
        .as_mut()
        .ok_or_else(|| MailErr::new("closed", "SMTP client is closed", "connect", 0))?;
    conn.send_message(message)
}

pub fn close_client(id: u64) {
    if let Some(slot) = clients()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id)
        && let Some(mut conn) = slot.lock().unwrap_or_else(|e| e.into_inner()).take()
    {
        conn.close();
    }
}

pub fn connect_client(url: &str, default_from: Option<Address>) -> Result<u64, MailErr> {
    let config = parse_mail_url(url)?;
    let conn = MailConn::open(config, default_from)?;
    Ok(register_client(conn))
}

fn sanitize_server_text(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() + ch.len_utf8() > 256 {
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn auth_rejected(reply: SmtpReply) -> MailErr {
    MailErr::new(
        "auth",
        format!("SMTP authentication failed with code {}", reply.code),
        "auth",
        reply.code as i64,
    )
}

pub fn mail_connect_policy(url: &str) -> Result<(String, u16, Option<String>), MailErr> {
    let cfg = parse_mail_url(url)?;
    Ok((cfg.host.clone(), cfg.port, cfg.ca_file.clone()))
}

fn validate_message(message: &Message, from: &Address) -> Result<Vec<Address>, MailErr> {
    if message.to.is_empty() {
        return Err(MailErr::new(
            "invalid_message",
            "Message requires at least one to recipient",
            "rcpt_to",
            0,
        ));
    }
    let recipient_count = message.to.len() + message.cc.len() + message.bcc.len();
    if recipient_count > MAX_RECIPIENTS || message.reply_to.len() > MAX_RECIPIENTS {
        return Err(MailErr::new(
            "invalid_message",
            "Message has too many recipients",
            "rcpt_to",
            0,
        ));
    }
    if message.text.is_none() && message.html.is_none() {
        return Err(MailErr::new(
            "invalid_message",
            "Message requires text, html, or both",
            "data",
            0,
        ));
    }
    validate_address(from, "mail_from")?;
    let mut recipients = Vec::with_capacity(recipient_count);
    for address in message.to.iter().chain(&message.cc).chain(&message.bcc) {
        validate_address(address, "rcpt_to")?;
        recipients.push(address.clone());
    }
    for address in &message.reply_to {
        validate_address(address, "data")?;
    }
    validate_header_value(&message.subject, "subject")?;
    if message.attachments.len() > MAX_ATTACHMENTS {
        return Err(MailErr::new(
            "invalid_message",
            "Message has too many attachments",
            "data",
            0,
        ));
    }
    for attachment in &message.attachments {
        validate_header_value(&attachment.filename, "filename")?;
        if attachment.filename.is_empty() || attachment.filename.len() > 220 {
            return Err(MailErr::new(
                "invalid_message",
                "Attachment filename must be between 1 and 220 bytes",
                "data",
                0,
            ));
        }
        if attachment.data.len() > MAX_ATTACHMENT_BYTES {
            return Err(MailErr::new(
                "message_too_large",
                "Attachment exceeds the 5 MiB limit",
                "data",
                0,
            ));
        }
        validate_content_type(&attachment.content_type)?;
        if attachment.content_type.len() > 127 {
            return Err(MailErr::new(
                "invalid_message",
                "Attachment content_type exceeds 127 bytes",
                "data",
                0,
            ));
        }
        if let Some(cid) = &attachment.content_id {
            validate_header_value(cid, "content_id")?;
            if cid.is_empty()
                || cid.len() > 255
                || cid
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || matches!(b, b'<' | b'>'))
            {
                return Err(MailErr::new(
                    "invalid_message",
                    "Invalid attachment content_id",
                    "data",
                    0,
                ));
            }
            if message.html.is_none() {
                return Err(MailErr::new(
                    "invalid_message",
                    "Inline attachments require an HTML body",
                    "data",
                    0,
                ));
            }
        }
    }
    Ok(recipients)
}

fn estimate_text_body_bytes(value: &str) -> usize {
    let bytes = value.as_bytes();
    let mut norm_len = 0usize;
    let mut line_len = 0usize;
    let mut all_7bit = true;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' {
            norm_len = norm_len.saturating_add(2);
            line_len = 0;
            i += if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
        } else if b == b'\n' {
            norm_len = norm_len.saturating_add(2);
            line_len = 0;
            i += 1;
        } else {
            if b != b'\t' && !(0x20..=0x7e).contains(&b) {
                all_7bit = false;
            }
            norm_len = norm_len.saturating_add(1);
            line_len = line_len.saturating_add(1);
            if line_len > 998 {
                all_7bit = false;
            }
            i += 1;
        }
    }
    if all_7bit {
        norm_len
    } else {
        let b64_len = norm_len.div_ceil(3).saturating_mul(4);
        b64_len.saturating_add((b64_len / 76).saturating_mul(2))
    }
}

fn estimated_encoded_size(message: &Message) -> usize {
    let address_bytes = message
        .from
        .iter()
        .chain(&message.to)
        .chain(&message.cc)
        .chain(&message.bcc)
        .chain(&message.reply_to)
        .map(|a| {
            a.email
                .len()
                .saturating_add(a.name.as_ref().map_or(0, String::len))
        })
        .sum::<usize>();
    let attachment_headers = message
        .attachments
        .iter()
        .map(|a| {
            a.filename
                .len()
                .saturating_add(a.content_type.len())
                .saturating_add(a.content_id.as_ref().map_or(0, String::len))
        })
        .sum::<usize>();
    message
        .text
        .as_ref()
        .map_or(0, |v| estimate_text_body_bytes(v))
        .saturating_add(
            message
                .html
                .as_ref()
                .map_or(0, |v| estimate_text_body_bytes(v)),
        )
        .saturating_add(
            message
                .attachments
                .iter()
                .map(|a| {
                    let b64_len = a.data.len().div_ceil(3).saturating_mul(4);
                    b64_len.saturating_add((b64_len / 76).saturating_mul(2))
                })
                .sum::<usize>(),
        )
        .saturating_add(address_bytes)
        .saturating_add(attachment_headers)
        .saturating_add(message.subject.len())
        .saturating_add(512)
}

fn is_7bit_text(value: &str) -> bool {
    value.is_ascii()
        && value
            .bytes()
            .all(|b| b == b'\r' || b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b))
        && value.split("\r\n").all(|line| line.len() <= 998)
}

fn validate_address(address: &Address, stage: &str) -> Result<(), MailErr> {
    if address.email.chars().any(char::is_control)
        || address.name.as_ref().is_some_and(|name| name.chars().any(char::is_control))
    {
        return Err(MailErr::new(
            "invalid_address",
            "Email address or display name contains a control character",
            stage,
            0,
        ));
    }
    let Some((local, domain)) = address.email.rsplit_once('@') else {
        return Err(MailErr::new(
            "invalid_address",
            "Address must contain one @ separator",
            stage,
            0,
        ));
    };
    if local.is_empty()
        || domain.is_empty()
        || address.email.len() > 254
        || local.len() > 64
        || domain.len() > 255
        || !address.email.is_ascii()
    {
        return Err(MailErr::new(
            "invalid_address",
            "Invalid SMTP address or unsupported SMTPUTF8 address",
            stage,
            0,
        ));
    }
    if local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                        | b'-'
                )
        })
    {
        return Err(MailErr::new(
            "invalid_address",
            "Invalid SMTP local-part",
            stage,
            0,
        ));
    }
    if domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || domain
            .split('.')
            .any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
            })
    {
        return Err(MailErr::new(
            "invalid_address",
            "Invalid SMTP domain",
            stage,
            0,
        ));
    }
    Ok(())
}

fn validate_header_value(value: &str, field: &str) -> Result<(), MailErr> {
    if value.chars().any(|ch| ch.is_control()) {
        return Err(MailErr::new(
            "invalid_message",
            format!("{} contains a control character", field),
            "data",
            0,
        ));
    }
    Ok(())
}

fn validate_content_type(value: &str) -> Result<(), MailErr> {
    validate_header_value(value, "content_type")?;
    let Some((ty, sub)) = value.split_once('/') else {
        return Err(MailErr::new(
            "invalid_message",
            "Attachment content_type must use type/subtype",
            "data",
            0,
        ));
    };
    let valid_token = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    if !valid_token(ty) || !valid_token(sub) || sub.contains('/') {
        return Err(MailErr::new(
            "invalid_message",
            "Invalid attachment content_type",
            "data",
            0,
        ));
    }
    Ok(())
}

fn build_mime(message: &Message, from: &Address, max_bytes: usize) -> Result<String, MailErr> {
    let entity = build_body_entity(message)?;
    let from_header = format_address(from)?;
    let to_header = message
        .to
        .iter()
        .map(format_address)
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let cc_header = message
        .cc
        .iter()
        .map(format_address)
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let reply_header = message
        .reply_to
        .iter()
        .map(format_address)
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let subject = encode_header_words(&message.subject)?;
    let date = rfc5322_date(SystemTime::now())?;
    let mut random = [0u8; 16];
    fill_random_bytes(&mut random).map_err(|_| {
        MailErr::new(
            "encoding",
            "Could not generate a message identifier",
            "data",
            0,
        )
    })?;
    let domain = from
        .email
        .rsplit_once('@')
        .map(|(_, d)| d)
        .unwrap_or("localhost");
    let message_id = format!("<{}@{}>", hex_lower(&random), domain);
    let mut out = String::new();
    push_header(&mut out, "From", &from_header)?;
    push_header(&mut out, "To", &to_header)?;
    if !cc_header.is_empty() {
        push_header(&mut out, "Cc", &cc_header)?;
    }
    if !reply_header.is_empty() {
        push_header(&mut out, "Reply-To", &reply_header)?;
    }
    push_header(&mut out, "Subject", &subject)?;
    push_header(&mut out, "Date", &date)?;
    push_header(&mut out, "Message-ID", &message_id)?;
    push_header(&mut out, "MIME-Version", "1.0")?;
    push_header(&mut out, "Content-Type", &entity.content_type)?;
    if !entity.headers.is_empty() {
        out.push_str(&entity.headers);
    }
    out.push_str("\r\n");
    out.push_str(&entity.body);
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    if out.len() > max_bytes {
        return Err(MailErr::new(
            "message_too_large",
            "Encoded MIME message exceeds max_message_bytes",
            "data",
            0,
        ));
    }
    Ok(out)
}

struct MimeEntity {
    content_type: String,
    headers: String,
    body: String,
}

fn build_body_entity(message: &Message) -> Result<MimeEntity, MailErr> {
    let inline: Vec<&Attachment> = message
        .attachments
        .iter()
        .filter(|a| a.content_id.is_some())
        .collect();
    let regular: Vec<&Attachment> = message
        .attachments
        .iter()
        .filter(|a| a.content_id.is_none())
        .collect();
    let mut body_entities = Vec::new();
    if let Some(text) = &message.text {
        body_entities.push(text_part("text/plain", text)?);
    }
    if let Some(html) = &message.html {
        let html_part = text_part("text/html", html)?;
        if inline.is_empty() {
            body_entities.push(html_part);
        } else {
            body_entities.push(make_related(html_part, &inline)?);
        }
    }
    let base = if body_entities.len() == 1 {
        body_entities.remove(0)
    } else {
        make_multipart("multipart/alternative", body_entities)?
    };
    if regular.is_empty() {
        return Ok(base);
    }
    let mut parts = vec![base];
    for attachment in regular {
        parts.push(attachment_part(attachment)?);
    }
    make_multipart("multipart/mixed", parts)
}

fn text_part(subtype: &str, value: &str) -> Result<MimeEntity, MailErr> {
    let normalized = normalize_crlf(value);
    let (encoding, body) = if is_7bit_text(&normalized) {
        ("7bit", normalized)
    } else {
        (
            "base64",
            wrap_base64(&encode_base64(normalized.as_bytes()), 76),
        )
    };
    Ok(MimeEntity {
        content_type: format!(
            "{}/{}; charset=UTF-8",
            subtype.split('/').next().unwrap_or("text"),
            subtype.split('/').nth(1).unwrap_or("plain")
        ),
        headers: format!("Content-Transfer-Encoding: {}\r\n", encoding),
        body: format!(
            "{}{}",
            body,
            if body.ends_with("\r\n") || body.is_empty() {
                ""
            } else {
                "\r\n"
            }
        ),
    })
}

fn make_related(html: MimeEntity, inline: &[&Attachment]) -> Result<MimeEntity, MailErr> {
    let mut parts = vec![html];
    for attachment in inline {
        parts.push(attachment_part(attachment)?);
    }
    make_multipart("multipart/related", parts)
}

fn attachment_part(attachment: &Attachment) -> Result<MimeEntity, MailErr> {
    let boundary_name = encode_rfc2231(&attachment.filename);
    let fallback = attachment
        .filename
        .chars()
        .map(|ch| {
            if ch.is_ascii() && !ch.is_control() && ch != '"' && ch != '\\' {
                ch
            } else {
                '_'
            }
        })
        .collect::<String>();
    let disposition = if attachment.content_id.is_some() {
        "inline"
    } else {
        "attachment"
    };
    let mut headers = format!(
        "Content-Transfer-Encoding: base64\r\nContent-Disposition: {};\r\n filename=\"{}\";\r\n filename*=UTF-8''{}\r\n",
        disposition, fallback, boundary_name
    );
    if let Some(cid) = &attachment.content_id {
        headers.push_str(&format!("Content-ID: <{}>\r\n", cid));
    }
    let mut body = wrap_base64(&encode_base64(&attachment.data), 76);
    if !body.ends_with("\r\n") {
        body.push_str("\r\n");
    }
    Ok(MimeEntity {
        content_type: attachment.content_type.clone(),
        headers,
        body,
    })
}

fn make_multipart(kind: &str, parts: Vec<MimeEntity>) -> Result<MimeEntity, MailErr> {
    for _ in 0..8 {
        let mut bytes = [0u8; 18];
        fill_random_bytes(&mut bytes).map_err(|_| {
            MailErr::new("encoding", "Could not generate a MIME boundary", "data", 0)
        })?;
        let boundary = format!("=_conduit_{}", hex_lower(&bytes));
        let mut body = String::new();
        for part in &parts {
            body.push_str("--");
            body.push_str(&boundary);
            body.push_str("\r\n");
            body.push_str("Content-Type: ");
            body.push_str(&part.content_type);
            body.push_str("\r\n");
            body.push_str(&part.headers);
            body.push_str("\r\n");
            body.push_str(&part.body);
            if !body.ends_with("\r\n") {
                body.push_str("\r\n");
            }
        }
        body.push_str("--");
        body.push_str(&boundary);
        body.push_str("--\r\n");
        if !parts.iter().any(|p| {
            p.body.contains(&boundary)
                || p.headers.contains(&boundary)
                || p.content_type.contains(&boundary)
        }) {
            return Ok(MimeEntity {
                content_type: format!("{}; boundary=\"{}\"", kind, boundary),
                headers: String::new(),
                body,
            });
        }
    }
    Err(MailErr::new(
        "encoding",
        "Could not generate a collision-free MIME boundary",
        "data",
        0,
    ))
}

fn format_address(address: &Address) -> Result<String, MailErr> {
    validate_address(address, "data")?;
    match address.name.as_deref() {
        None | Some("") => Ok(address.email.clone()),
        Some(name) => {
            let display = if name.is_ascii() {
                format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
            } else {
                encode_header_words(name)?
            };
            Ok(format!("{} <{}>", display, address.email))
        }
    }
}

fn push_header(out: &mut String, name: &str, value: &str) -> Result<(), MailErr> {
    validate_header_value(value, name)?;
    let mut line_len = name.len() + 2;
    out.push_str(name);
    out.push_str(": ");
    let mut first = true;
    for word in value.split(' ') {
        if !first {
            if line_len + 1 + word.len() > 78 {
                if word.len() > 997 {
                    return Err(MailErr::new(
                        "invalid_message",
                        "Header token exceeds the SMTP line limit",
                        "data",
                        0,
                    ));
                }
                out.push_str("\r\n ");
                line_len = 1;
            } else {
                out.push(' ');
                line_len += 1;
            }
        }
        if line_len + word.len() > 998 {
            return Err(MailErr::new(
                "invalid_message",
                "Header line exceeds 998 columns",
                "data",
                0,
            ));
        }
        out.push_str(word);
        line_len += word.len();
        first = false;
    }
    out.push_str("\r\n");
    Ok(())
}

fn encode_header_words(value: &str) -> Result<String, MailErr> {
    validate_header_value(value, "header value")?;
    if value.is_ascii() {
        return Ok(value.to_string());
    }
    let mut out = Vec::new();
    let mut chunk = String::new();
    for ch in value.chars() {
        if !chunk.is_empty() && chunk.len() + ch.len_utf8() > 45 {
            out.push(format!("=?UTF-8?B?{}?=", encode_base64(chunk.as_bytes())));
            chunk.clear();
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        out.push(format!("=?UTF-8?B?{}?=", encode_base64(chunk.as_bytes())));
    }
    Ok(out.join(" "))
}

fn normalize_crlf(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    let bytes = value.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                out.push_str("\r\n");
                i += if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            b'\n' => {
                out.push_str("\r\n");
                i += 1;
            }
            _ => {
                let ch = value[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn dot_stuff_mime(mime: &str) -> Vec<u8> {
    let mut wire = Vec::with_capacity(mime.len() + 16);
    let bytes = mime.as_bytes();
    let mut start = 0usize;
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            if bytes[start..i].first() == Some(&b'.') {
                wire.push(b'.');
            }
            wire.extend_from_slice(&bytes[start..=i]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        if bytes[start..].first() == Some(&b'.') {
            wire.push(b'.');
        }
        wire.extend_from_slice(&bytes[start..]);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b".\r\n");
    wire
}

fn wrap_base64(value: &str, width: usize) -> String {
    let mut out = String::new();
    for (i, chunk) in value.as_bytes().chunks(width).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

fn encode_rfc2231(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_digit((b >> 4) & 0x0f));
            out.push(hex_digit(b & 0x0f));
        }
    }
    out
}

fn hex_digit(n: u8) -> char {
    b"0123456789ABCDEF"[n as usize] as char
}

fn hex_lower(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char);
    }
    out
}

fn rfc5322_date(time: SystemTime) -> Result<String, MailErr> {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            MailErr::new(
                "encoding",
                "System clock is before the Unix epoch",
                "data",
                0,
            )
        })?
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let sod = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    if !(1..=9999).contains(&year) {
        return Err(MailErr::new(
            "encoding",
            "Current date is outside RFC 5322 range",
            "data",
            0,
        ));
    }
    let weekday =
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][((days + 4).rem_euclid(7)) as usize];
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    Ok(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
        weekday, day, month_name, year, hour, minute, second
    ))
}

pub fn fuzz_mail_wire(data: &[u8]) {
    let mut cursor = io::Cursor::new(data);
    let mut session = SmtpSession {
        stream: Some(&mut cursor),
        config: MailConfig {
            host: "127.0.0.1".to_string(),
            port: 25,
            tls_mode: TlsMode::None,
            username: None,
            password: None,
            timeout: Duration::from_secs(1),
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            helo: "localhost".to_string(),
            verify: VerifyMode::VerifyFull,
            ca_file: None,
            ssl_pins: Vec::new(),
        },
        default_from: None,
        ehlo_caps: SmtpReply {
            code: 250,
            lines: Vec::new(),
        },
        broken: false,
        secured: false,
    };
    if let Ok(reply) = session.read_reply("ehlo") {
        let _ = reply.text();
        let _ = reply.has_capability("STARTTLS");
        let _ = reply.auth_mechanisms();
        let _ = reply.size_limit();
        let _ = reply.supports_size();
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_mail_url(s);
        let _ = encode_header_words(s);
        let _ = encode_rfc2231(s);
        let mut hdr = String::new();
        let _ = push_header(&mut hdr, "Subject", s);
        let _ = validate_address(
            &Address {
                email: s.to_string(),
                name: Some(s.to_string()),
            },
            "rcpt_to",
        );
        let _ = validate_content_type(s);
        let norm = normalize_crlf(s);
        let _ = dot_stuff_mime(&norm);
        let mut vals = crate::vm::value::OrderedMap::default();
        vals.set(
            crate::vm::value::MapKey::Str(std::sync::Arc::new(
                crate::vm::string::VmString::from("name"),
            )),
            crate::vm::value::MapVal::Obj(Obj::str(s)),
        );
        let _ = crate::native::mail_template::render(s, &vals, true);
        let _ = crate::native::mail_template::render(s, &vals, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::mpsc;

    struct DuplexEnd {
        rx: mpsc::Receiver<u8>,
        tx: mpsc::Sender<u8>,
        buf: VecDeque<u8>,
    }

    impl DuplexEnd {
        fn pair() -> (Self, Self) {
            let (tx_a, rx_b) = mpsc::channel();
            let (tx_b, rx_a) = mpsc::channel();
            (
                Self {
                    rx: rx_a,
                    tx: tx_a,
                    buf: VecDeque::new(),
                },
                Self {
                    rx: rx_b,
                    tx: tx_b,
                    buf: VecDeque::new(),
                },
            )
        }
    }

    impl Read for DuplexEnd {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if out.is_empty() {
                return Ok(0);
            }
            if let Some(first) = self.buf.pop_front() {
                out[0] = first;
                let mut n = 1;
                while n < out.len() {
                    if let Some(b) = self.buf.pop_front() {
                        out[n] = b;
                        n += 1;
                    } else {
                        break;
                    }
                }
                return Ok(n);
            }
            match self.rx.recv() {
                Ok(b) => {
                    out[0] = b;
                    let mut n = 1;
                    while n < out.len() {
                        match self.rx.try_recv() {
                            Ok(next) => {
                                out[n] = next;
                                n += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    Ok(n)
                }
                Err(_) => Ok(0),
            }
        }
    }

    impl Write for DuplexEnd {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            for &b in data {
                self.tx
                    .send(b)
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))?;
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn mail_url_parsing_validation_and_tls_rules() {
        let smtps = parse_mail_url(
            "smtps://user%40ex:p%3A%2Fss@mail.example.com?timeout_ms=2500&helo=app.local&tls_verify=ca",
        )
        .unwrap();
        assert_eq!(smtps.host, "mail.example.com");
        assert_eq!(smtps.port, 465);
        assert_eq!(smtps.tls_mode, TlsMode::Implicit);
        assert_eq!(smtps.username.as_deref(), Some("user@ex"));
        assert_eq!(smtps.password.as_deref(), Some("p:/ss"));
        assert_eq!(smtps.timeout, Duration::from_millis(2500));
        assert_eq!(smtps.helo, "app.local");
        assert_eq!(smtps.verify, VerifyMode::VerifyCa);

        let smtp = parse_mail_url("smtp://[::1]:2525?starttls=none&max_message_bytes=2048").unwrap();
        assert_eq!(smtp.host, "::1");
        assert_eq!(smtp.port, 2525);
        assert_eq!(smtp.tls_mode, TlsMode::None);
        assert_eq!(smtp.max_message_bytes, 2048);

        assert_eq!(parse_mail_url("http://smtp.example.com").err().unwrap().kind, "invalid_config");
        assert_eq!(
            parse_mail_url("smtp://smtp.example.com?starttls=none").err().unwrap().kind,
            "invalid_config"
        );
        assert_eq!(
            parse_mail_url("smtp://user:pass@127.0.0.1:2525?starttls=none")
                .err()
                .unwrap()
                .kind,
            "invalid_config"
        );
        assert_eq!(
            parse_mail_url("smtps://smtp.example.com?tls_verify=none")
                .err()
                .unwrap()
                .kind,
            "invalid_config"
        );
        assert_eq!(
            parse_mail_url("smtps://smtp.example.com?timeout_ms=0")
                .err()
                .unwrap()
                .kind,
            "invalid_config"
        );
    }

    #[test]
    fn mail_templates_escape_html_preserve_text_and_report_positions() {
        let mut vals = crate::vm::value::OrderedMap::default();
        vals.set(
            crate::vm::value::MapKey::Str(Arc::new(crate::vm::string::VmString::from("name"))),
            crate::vm::value::MapVal::Obj(Obj::str("<Alice & \"Bob\" ''>")),
        );
        vals.set(
            crate::vm::value::MapKey::Str(Arc::new(crate::vm::string::VmString::from("extra"))),
            crate::vm::value::MapVal::Obj(Obj::str("ignored")),
        );
        let rendered_html =
            crate::native::mail_template::render("\\{{Hi}} {{name}}!", &vals, true).unwrap();
        assert_eq!(
            rendered_html,
            "{{Hi}} &lt;Alice &amp; &quot;Bob&quot; &#39;&#39;&gt;!"
        );
        let rendered_text =
            crate::native::mail_template::render("\\{{Hi}} {{name}}!", &vals, false).unwrap();
        assert_eq!(rendered_text, "{{Hi}} <Alice & \"Bob\" ''>!");

        let err_unknown =
            crate::native::mail_template::render("hi {{missing}}", &vals, true).unwrap_err();
        assert!(err_unknown.contains("missing") && err_unknown.contains("byte 3"), "{err_unknown}");
        let err_bad_name =
            crate::native::mail_template::render("x {{1bad}}", &vals, false).unwrap_err();
        assert!(err_bad_name.contains("byte 2"), "{err_bad_name}");
        let err_unclosed =
            crate::native::mail_template::render("ab{{open", &vals, false).unwrap_err();
        assert!(err_unclosed.contains("byte 2"), "{err_unclosed}");
    }

    #[test]
    fn smtp_reply_parser_handles_multiline_and_rejects_malformed() {
        let make_sess = |bytes: &[u8]| -> SmtpSession<io::Cursor<Vec<u8>>> {
            SmtpSession {
                stream: Some(io::Cursor::new(bytes.to_vec())),
                config: parse_mail_url("smtp://127.0.0.1:2525?starttls=none").unwrap(),
                default_from: None,
                ehlo_caps: SmtpReply {
                    code: 0,
                    lines: Vec::new(),
                },
                broken: false,
                secured: false,
            }
        };

        let mut ok = make_sess(b"250-smtp.example Hello\r\n250-SIZE 1048576\r\n250 AUTH PLAIN LOGIN\r\n");
        let reply = ok.read_reply("ehlo").unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.size_limit(), Some(1_048_576));
        assert_eq!(reply.auth_mechanisms(), vec!["PLAIN", "LOGIN"]);

        let mut mismatch = make_sess(b"250-first\r\n251 second\r\n");
        assert_eq!(mismatch.read_reply("ehlo").unwrap_err().kind, "smtp_rejected");

        let mut bare_lf = make_sess(b"250 ok\n");
        assert_eq!(bare_lf.read_reply("ehlo").unwrap_err().kind, "smtp_rejected");

        let mut ctrl = make_sess(b"250 \x07bell\r\n");
        assert_eq!(ctrl.read_reply("ehlo").unwrap_err().kind, "smtp_rejected");

        let long_line = vec![b'a'; MAX_REPLY_LINE_BYTES + 2];
        let mut too_long = make_sess(&long_line);
        assert_eq!(too_long.read_reply("ehlo").unwrap_err().kind, "smtp_rejected");

        let mut too_many = Vec::new();
        for _ in 0..=MAX_REPLY_LINES {
            too_many.extend_from_slice(b"250-line\r\n");
        }
        too_many.extend_from_slice(b"250 done\r\n");
        assert_eq!(make_sess(&too_many).read_reply("ehlo").unwrap_err().kind, "smtp_rejected");
    }

    #[test]
    fn generic_smtp_session_enforces_starttls_injection_auth_after_tls_and_single_ehlo() {
        fn read_line_raw(end: &mut DuplexEnd) -> String {
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while end.read(&mut b).unwrap() == 1 {
                buf.push(b[0]);
                if buf.ends_with(b"\r\n") {
                    break;
                }
            }
            String::from_utf8(buf).unwrap()
        }

        // 1. Missing STARTTLS capability -> tls error.
        {
            let (client_end, mut server_end) = DuplexEnd::pair();
            let h = std::thread::spawn(move || {
                server_end.write_all(b"220 mock ESMTP\r\n").unwrap();
                let cmd = read_line_raw(&mut server_end);
                assert_eq!(cmd, "EHLO localhost\r\n");
                server_end.write_all(b"250 AUTH PLAIN\r\n").unwrap();
            });
            let cfg = parse_mail_url("smtp://user:secret@mail.example.com").unwrap();
            let err = SmtpSession::open_with_upgrader(
                client_end,
                cfg,
                None,
                false,
                |_| Ok(()),
                |s, _| Ok(s),
            )
            .err()
            .unwrap();
            assert_eq!(err.kind, "tls");
            assert_eq!(err.stage, "starttls");
            h.join().unwrap();
        }

        // 2. STARTTLS response injection (extra plaintext bytes pending) -> tls error before upgrade.
        {
            let (client_end, mut server_end) = DuplexEnd::pair();
            let h = std::thread::spawn(move || {
                server_end.write_all(b"220 mock ESMTP\r\n").unwrap();
                let _ = read_line_raw(&mut server_end);
                server_end.write_all(b"250 STARTTLS\r\n").unwrap();
                let cmd = read_line_raw(&mut server_end);
                assert_eq!(cmd, "STARTTLS\r\n");
                server_end
                    .write_all(b"220 Ready to start TLS\r\n500 INJECTED\r\n")
                    .unwrap();
            });
            let cfg = parse_mail_url("smtp://mail.example.com").unwrap();
            let err = SmtpSession::open_with_upgrader(
                client_end,
                cfg,
                None,
                false,
                |s| {
                    let mut byte = [0u8; 1];
                    if s.rx.try_recv().is_ok_and(|b| {
                        byte[0] = b;
                        true
                    }) {
                        return Err(MailErr::new(
                            "tls",
                            "Unexpected plaintext bytes after STARTTLS response",
                            "starttls",
                            0,
                        ));
                    }
                    Ok(())
                },
                |_, _| panic!("upgrade must not run on injected plaintext"),
            )
            .err()
            .unwrap();
            assert_eq!(err.kind, "tls");
            assert_eq!(err.stage, "starttls");
            h.join().unwrap();
        }

        // 3. Valid STARTTLS upgrade -> second EHLO -> AUTH LOGIN -> send reuses cached EHLO (no 3rd EHLO).
        {
            let (client_end, mut server_end) = DuplexEnd::pair();
            let seen_cmds = Arc::new(Mutex::new(Vec::<String>::new()));
            let seen_srv = Arc::clone(&seen_cmds);
            let h = std::thread::spawn(move || {
                server_end.write_all(b"220 mock ESMTP\r\n").unwrap();
                let c1 = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(c1);
                server_end.write_all(b"250-hello\r\n250 STARTTLS\r\n").unwrap();
                let c2 = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(c2);
                server_end.write_all(b"220 Go ahead\r\n").unwrap();
                let c3 = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(c3);
                server_end
                    .write_all(b"250-tls-ok\r\n250-SIZE 65536\r\n250 AUTH LOGIN\r\n")
                    .unwrap();
                let c4 = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(c4);
                server_end.write_all(b"334 VXNlcm5hbWU6\r\n").unwrap();
                let u = read_line_raw(&mut server_end);
                assert_eq!(u, "YWxpY2U=\r\n");
                server_end.write_all(b"334 UGFzc3dvcmQ6\r\n").unwrap();
                let p = read_line_raw(&mut server_end);
                assert_eq!(p, "czNjcjN0\r\n");
                server_end.write_all(b"235 Auth OK\r\n").unwrap();

                let mf = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(mf);
                server_end.write_all(b"250 ok\r\n").unwrap();
                let rt = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(rt);
                server_end.write_all(b"250 ok\r\n").unwrap();
                let dt = read_line_raw(&mut server_end);
                seen_srv.lock().unwrap().push(dt);
                server_end.write_all(b"354 data\r\n").unwrap();
                let mut body = Vec::new();
                while !body.ends_with(b"\r\n.\r\n") {
                    let line = read_line_raw(&mut server_end);
                    body.extend_from_slice(line.as_bytes());
                }
                server_end.write_all(b"250 queued\r\n").unwrap();
            });
            let cfg = parse_mail_url("smtp://alice:s3cr3t@mail.example.com").unwrap();
            let from = Address {
                email: "alice@example.com".to_string(),
                name: None,
            };
            let mut upgraded_flag = false;
            let mut sess = SmtpSession::open_with_upgrader(
                client_end,
                cfg,
                Some(from),
                false,
                |_| Ok(()),
                |s, c| {
                    assert_eq!(c.host, "mail.example.com");
                    upgraded_flag = true;
                    Ok(s)
                },
            )
            .unwrap();
            assert!(upgraded_flag);
            let msg = Message {
                from: None,
                to: vec![Address {
                    email: "bob@example.com".to_string(),
                    name: None,
                }],
                cc: Vec::new(),
                bcc: Vec::new(),
                reply_to: Vec::new(),
                subject: "Sub".to_string(),
                text: Some("hi".to_string()),
                html: None,
                attachments: Vec::new(),
            };
            sess.send_message(&msg).unwrap();
            h.join().unwrap();
            let cmds = seen_cmds.lock().unwrap();
            assert_eq!(
                &*cmds,
                &[
                    "EHLO localhost\r\n",
                    "STARTTLS\r\n",
                    "EHLO localhost\r\n",
                    "AUTH LOGIN\r\n",
                    "MAIL FROM:<alice@example.com> SIZE=",
                ]
                .into_iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .into_iter()
                .take(4)
                .chain(std::iter::once(cmds[4].clone()))
                .chain(std::iter::once("RCPT TO:<bob@example.com>\r\n".to_string()))
                .chain(std::iter::once("DATA\r\n".to_string()))
                .collect::<Vec<_>>()
            );
            assert!(cmds[4].starts_with("MAIL FROM:<alice@example.com> SIZE="));
        }

        // 4. Failed AUTH never includes password or encoded token in MailErr.
        {
            let (client_end, mut server_end) = DuplexEnd::pair();
            let h = std::thread::spawn(move || {
                server_end.write_all(b"220 mock\r\n").unwrap();
                let _ = read_line_raw(&mut server_end);
                server_end.write_all(b"250 AUTH PLAIN\r\n").unwrap();
                let _ = read_line_raw(&mut server_end);
                server_end.write_all(b"535 Invalid credentials\r\n").unwrap();
            });
            let cfg = parse_mail_url("smtps://alice:super_secret_pw@mail.example.com").unwrap();
            let err = SmtpSession::open_with_upgrader(
                client_end,
                cfg,
                None,
                true,
                |_| Ok(()),
                |s, _| Ok(s),
            )
            .err()
            .unwrap();
            assert_eq!(err.kind, "auth");
            assert_eq!(err.smtp_code, 535);
            assert!(!err.message.contains("super_secret_pw"));
            assert!(!err.message.contains("c3VwZXJfc2VjcmV0X3B3"));
            h.join().unwrap();
        }
    }

    #[test]
    fn mime_encoding_headers_folding_dot_stuffing_and_limits() {
        // validate_address propagates caller stage
        let bad_addr = Address {
            email: "bad".to_string(),
            name: None,
        };
        assert_eq!(validate_address(&bad_addr, "connect").unwrap_err().stage, "connect");

        // RFC 2047 UTF-8 encoded words stay <= 75 chars and split cleanly at UTF-8 boundaries
        let long_utf8 = "Привет ".repeat(15) + "тест";
        let words = encode_header_words(&long_utf8).unwrap();
        for w in words.split(' ') {
            assert!(w.starts_with("=?UTF-8?B?") && w.ends_with("?="));
            assert!(w.len() <= 75, "encoded-word too long: {}", w.len());
        }

        // Multipart structure with text + html + inline cid + attachment, folded Content-Disposition, hidden BCC
        let msg = Message {
            from: None,
            to: vec![Address {
                email: "to@example.com".to_string(),
                name: Some("Имя Получателя".to_string()),
            }],
            cc: vec![Address {
                email: "cc@example.com".to_string(),
                name: None,
            }],
            bcc: vec![Address {
                email: "hidden-bcc@example.com".to_string(),
                name: None,
            }],
            reply_to: vec![Address {
                email: "reply@example.com".to_string(),
                name: None,
            }],
            subject: "Тест письма".to_string(),
            text: Some("line1\n.dotline".to_string()),
            html: Some("<p>Hi <img src=\"cid:logo1\"></p>".to_string()),
            attachments: vec![
                Attachment {
                    filename: "отчёт 1.png".to_string(),
                    content_type: "image/png".to_string(),
                    data: vec![1, 2, 3, 4],
                    content_id: Some("logo1".to_string()),
                },
                Attachment {
                    filename: "report.bin".to_string(),
                    content_type: "application/octet-stream".to_string(),
                    data: b"binary-bytes".to_vec(),
                    content_id: None,
                },
            ],
        };
        let from = Address {
            email: "sender@example.org".to_string(),
            name: Some("Sender Name".to_string()),
        };
        let mime = build_mime(&msg, &from, DEFAULT_MAX_MESSAGE_BYTES).unwrap();
        assert!(mime.contains("\r\nDate: "));
        assert!(mime.contains("\r\nMessage-ID: <"));
        assert!(mime.contains("@example.org>\r\n"));
        assert!(mime.contains("\r\nMIME-Version: 1.0\r\n"));
        assert!(mime.contains("multipart/mixed"));
        assert!(mime.contains("multipart/alternative"));
        assert!(mime.contains("multipart/related"));
        assert!(mime.contains("Content-ID: <logo1>\r\n"));
        assert!(mime.contains("Content-Disposition: attachment;\r\n filename=\"report.bin\";\r\n filename*=UTF-8''report.bin\r\n"));
        assert!(!mime.contains("hidden-bcc@example.com"));

        // Dot stuffing preserves leading dots safely
        let stuffed = String::from_utf8(dot_stuff_mime("Subject: a\r\n\r\nhello\r\n.dot\r\n")).unwrap();
        assert!(stuffed.ends_with("\r\n..dot\r\n.\r\n"), "stuffed: {stuffed}");

        // Header CR/LF control rejection
        let mut bad_msg = msg.clone();
        bad_msg.subject = "bad\r\nBcc: evil@example.com".to_string();
        assert_eq!(validate_message(&bad_msg, &from).unwrap_err().kind, "invalid_message");

        // Pre-Base64 size estimation rejects oversized text without allocating MIME
        let huge = Message {
            from: Some(from.clone()),
            to: vec![Address {
                email: "to@example.com".to_string(),
                name: None,
            }],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            subject: "Big".to_string(),
            text: Some("ж".repeat(3000)),
            html: None,
            attachments: Vec::new(),
        };
        assert!(estimated_encoded_size(&huge) > 4096);
    }

    #[test]
    fn fuzz_mail_wire_smoke_never_panics() {
        for sample in [
            b"".as_slice(),
            b"220-hi\r\n250 ok\r\n",
            b"smtp://[::1]:2525?starttls=none",
            b"Subject: {{name}} \r\n\x00\xff",
        ] {
            fuzz_mail_wire(sample);
        }
    }
}
