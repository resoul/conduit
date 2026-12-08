//! Pure-Rust TLS 1.2 / 1.3 client implementation.

pub mod asn1;
pub mod crypto;
pub mod error;
pub mod handshake;
pub mod pem;
pub mod record;
pub mod roots;
mod session;
pub mod tls12;
pub mod tls13;
pub mod verify;
pub mod x509;

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::native::tls::crypto::{Zeroize, zeroize_vec_full};
use crate::native::tls::error::{AlertDescription, TlsError};
use crate::native::tls::handshake::{HT_KEY_UPDATE, HT_NEW_SESSION_TICKET, HandshakeReader, wrap_handshake};
use crate::native::tls::record::{CT_ALERT, CT_APPLICATION_DATA, CT_HANDSHAKE, RecordLayer};

const MAX_TLS13_KEY_UPDATES: u32 = 32;
use crate::native::tls::roots::RootSource;
use crate::native::tls::session::{Resumption, SessionKey, store_ticket, take_ticket};
use crate::native::tls::tls13::{
    Tls13Secrets, connect_tls_handshake_with_ticket, derive_next_app_secret,
    make_tls13_cipher_state,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    Disable,
    VerifyCa,
    VerifyFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub server_name: String,
    pub verify: VerifyMode,
    pub roots: RootSource,
    pub alpn: Vec<&'static [u8]>,
    pub min_version: TlsVersion,
    pub handshake_timeout: Duration,
    pub pin_sha256: Vec<[u8; 32]>,
}

impl TlsConfig {
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            verify: VerifyMode::VerifyFull,
            roots: RootSource::System,
            alpn: Vec::new(),
            min_version: TlsVersion::Tls12,
            handshake_timeout: Duration::from_secs(10),
            pin_sha256: Vec::new(),
        }
    }
}

pub struct TlsStream<S: Read + Write> {
    inner: S,
    record: RecordLayer,
    hs_reader: HandshakeReader,
    app_buf: Vec<u8>,
    app_pos: usize,
    eof_clean: bool,
    alpn: Option<Vec<u8>>,
    leaf_cert_der: Option<Vec<u8>>,
    tls13_secrets: Option<Tls13Secrets>,
    peer_key_updates: u32,
    session: Option<(SessionKey, Resumption)>,
    resumed: bool,
}

impl<S: Read + Write> Drop for TlsStream<S> {
    fn drop(&mut self) {
        zeroize_vec_full(&mut self.app_buf);
    }
}

impl<S: Read + Write> TlsStream<S> {
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Whether the server authenticated this connection via a TLS 1.3 session ticket.
    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    pub fn leaf_cert_der(&self) -> Option<&[u8]> {
        self.leaf_cert_der.as_deref()
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    fn handle_post_handshake_bytes(&mut self, data: &[u8]) -> Result<(), TlsError> {
        self.hs_reader.push_bytes(data)?;
        while let Some((mt, raw)) = self.hs_reader.next_message()? {
            match mt {
                HT_NEW_SESSION_TICKET => {
                    if let Some((key, resumption)) = &mut self.session
                        && let Some(secrets) = &self.tls13_secrets
                    {
                        store_ticket(key, resumption, secrets.suite, &raw[4..])?;
                        resumption.remaining_tickets -= 1;
                        if resumption.remaining_tickets == 0 {
                            self.session = None;
                        }
                    }
                }
                HT_KEY_UPDATE => {
                    if raw.len() != 5 {
                        return Err(TlsError::DecodeError("invalid KeyUpdate length"));
                    }
                    self.peer_key_updates = self.peer_key_updates.saturating_add(1);
                    if self.peer_key_updates > MAX_TLS13_KEY_UPDATES {
                        return Err(TlsError::ProtocolError(
                            "excessive TLS 1.3 KeyUpdate messages".to_string(),
                        ));
                    }
                    let req = raw[4];
                    if req > 1 {
                        return Err(TlsError::DecodeError("invalid KeyUpdate request_update"));
                    }
                    if let Some(secrets) = &mut self.tls13_secrets {
                        secrets.server_app_secret =
                            derive_next_app_secret(secrets.suite, &secrets.server_app_secret);
                        self.record.read_state =
                            make_tls13_cipher_state(secrets.suite, &secrets.server_app_secret);
                        if req == 1 {
                            let ku = wrap_handshake(HT_KEY_UPDATE, &[0]);
                            self.record.write_record(&mut self.inner, CT_HANDSHAKE, &ku)?;
                            secrets.client_app_secret =
                                derive_next_app_secret(secrets.suite, &secrets.client_app_secret);
                            self.record.write_state =
                                make_tls13_cipher_state(secrets.suite, &secrets.client_app_secret);
                        }
                    }
                }
                _ => {
                    return Err(TlsError::ProtocolError(format!(
                        "unexpected post-handshake message type {mt}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn send_key_update_if_needed(&mut self) -> Result<(), TlsError> {
        if self.record.write_state.needs_tls13_rekey()
            && let Some(secrets) = &mut self.tls13_secrets
        {
            let ku = wrap_handshake(HT_KEY_UPDATE, &[0]);
            self.record.write_record(&mut self.inner, CT_HANDSHAKE, &ku)?;
            secrets.client_app_secret =
                derive_next_app_secret(secrets.suite, &secrets.client_app_secret);
            self.record.write_state =
                make_tls13_cipher_state(secrets.suite, &secrets.client_app_secret);
        }
        Ok(())
    }

    pub fn send_close_notify(&mut self) {
        let _ = self.record.write_record(&mut self.inner, CT_ALERT, &[1, 0]);
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.app_pos < self.app_buf.len() {
                let avail = self.app_buf.len() - self.app_pos;
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.app_buf[self.app_pos..self.app_pos + n]);
                self.app_pos += n;
                if self.app_pos == self.app_buf.len() {
                    self.app_buf.zeroize();
                    self.app_pos = 0;
                }
                return Ok(n);
            }
            if self.eof_clean {
                return Ok(0);
            }

            let (ct, payload) = self
                .record
                .read_record(&mut self.inner)
                .map_err(tls_to_io_error)?;
            match ct {
                CT_APPLICATION_DATA => {
                    if !payload.is_empty() {
                        let n = payload.len().min(buf.len());
                        buf[..n].copy_from_slice(&payload[..n]);
                        if n < payload.len() {
                            self.app_buf.clear();
                            self.app_pos = 0;
                            self.app_buf.extend_from_slice(&payload[n..]);
                        }
                        return Ok(n);
                    }
                }
                CT_HANDSHAKE => {
                    let owned = payload.to_vec();
                    self.handle_post_handshake_bytes(&owned)
                        .map_err(tls_to_io_error)?;
                }
                CT_ALERT => {
                    if payload.len() >= 2
                        && AlertDescription::from_u8(payload[1]) == AlertDescription::CloseNotify
                    {
                        self.eof_clean = true;
                        return Ok(0);
                    }
                    let desc = payload
                        .get(1)
                        .copied()
                        .map(AlertDescription::from_u8)
                        .unwrap_or(AlertDescription::DecodeError);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("TLS alert: {}", desc.as_str()),
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type {ct}"),
                    ));
                }
            }
        }
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.send_key_update_if_needed().map_err(tls_to_io_error)?;
        self.record
            .write_record(&mut self.inner, CT_APPLICATION_DATA, buf)
            .map_err(tls_to_io_error)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl TlsStream<TcpStream> {
    pub fn is_alive_probe(&mut self) -> bool {
        if self.eof_clean || self.app_pos < self.app_buf.len() {
            return false;
        }
        if self.inner.set_nonblocking(true).is_err() {
            return false;
        }
        let mut alive = true;
        loop {
            match self.record.try_read_record_nonblocking(&mut self.inner) {
                Ok(None) => break,
                Ok(Some((CT_HANDSHAKE, payload))) => {
                    let owned = payload.to_vec();
                    if self.handle_post_handshake_bytes(&owned).is_err() {
                        alive = false;
                        break;
                    }
                }
                Ok(Some((CT_ALERT, _))) | Ok(Some((CT_APPLICATION_DATA, _))) | Ok(Some(_)) | Err(_) => {
                    alive = false;
                    break;
                }
            }
        }
        let _ = self.inner.set_nonblocking(false);
        alive
    }
}

pub fn connect(tcp: TcpStream, cfg: &TlsConfig) -> Result<TlsStream<TcpStream>, TlsError> {
    let prev_read = tcp.read_timeout().ok().flatten();
    let prev_write = tcp.write_timeout().ok().flatten();
    let _ = tcp.set_read_timeout(Some(cfg.handshake_timeout));
    let _ = tcp.set_write_timeout(Some(cfg.handshake_timeout));

    let port = tcp.peer_addr().ok().map(|addr| addr.port());
    let cfg_with_roots = if port.is_some()
        && cfg.verify != VerifyMode::Disable
        && let RootSource::File(path) = &cfg.roots
    {
        let mut snapshot = cfg.clone();
        snapshot.roots = RootSource::Inline(roots::read_ca_file(path)?);
        Some(snapshot)
    } else {
        None
    };
    let cfg = cfg_with_roots.as_ref().unwrap_or(cfg);
    let key = port.map(|port| SessionKey::new(cfg, port));
    let res = connect_stream_inner(tcp, cfg, key);
    if let Ok(ref s) = res {
        let _ = s.get_ref().set_read_timeout(prev_read);
        let _ = s.get_ref().set_write_timeout(prev_write);
    }
    res
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.eq_ignore_ascii_case("localhost")
        || unbracketed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Emits a once-per-process-and-host warning when a database driver connects to a non-loopback
/// host without verified TLS. Intentionally does not exempt RFC1918 private IPs or Docker hostnames.
pub(crate) fn warn_db_insecure_tls_once(driver: &str, host: &str, detail: &str, hint: &str) {
    static WARNED_HOSTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<(String, String)>>> =
        std::sync::OnceLock::new();
    if is_loopback_host(host) {
        return;
    }
    let set = WARNED_HOSTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let key = (driver.to_string(), host.trim_end_matches('.').to_ascii_lowercase());
    let inserted = set
        .lock()
        .map(|mut g| g.len() < 1024 && g.insert(key))
        .unwrap_or(false);
    if inserted {
        eprintln!(
            "[{driver}] WARNING: connecting to non-loopback host '{host}' without verified TLS ({detail}). Add {hint}."
        );
    }
}

fn warn_if_insecure_disable(cfg: &TlsConfig) {
    static WARNED_DISABLE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if cfg.verify == VerifyMode::Disable
        && !is_loopback_host(&cfg.server_name)
        && WARNED_DISABLE.set(()).is_ok()
    {
        eprintln!(
            "[cdt.tls] WARNING: TLS certificate verification is disabled for non-loopback host '{}'",
            cfg.server_name
        );
    }
}

pub fn connect_stream<S: Read + Write>(
    stream: S,
    cfg: &TlsConfig,
) -> Result<TlsStream<S>, TlsError> {
    connect_stream_inner(stream, cfg, None)
}

fn connect_stream_inner<S: Read + Write>(
    mut stream: S,
    cfg: &TlsConfig,
    key: Option<SessionKey>,
) -> Result<TlsStream<S>, TlsError> {
    warn_if_insecure_disable(cfg);
    let allow_tls12 = cfg.min_version == TlsVersion::Tls12;
    let ticket = key.as_ref().and_then(take_ticket);
    let connection =
        connect_tls_handshake_with_ticket(&mut stream, cfg, allow_tls12, key.is_some(), ticket)?;
    let outcome = connection.outcome;
    Ok(TlsStream {
        inner: stream,
        record: outcome.record,
        hs_reader: HandshakeReader::new(),
        app_buf: Vec::with_capacity(4096),
        app_pos: 0,
        eof_clean: false,
        alpn: outcome.alpn,
        leaf_cert_der: outcome.leaf_cert_der,
        tls13_secrets: outcome.tls13_secrets,
        peer_key_updates: 0,
        session: key.zip(connection.resumption),
        resumed: connection.resumed,
    })
}

fn tls_to_io_error(e: TlsError) -> io::Error {
    match e {
        TlsError::Io(io_err) => io_err,
        TlsError::UnexpectedEof => io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()),
        TlsError::Timeout => io::Error::new(io::ErrorKind::TimedOut, e.to_string()),
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

/// Transport abstraction for DB and network drivers (zero overhead for Plain TCP).
pub enum Transport {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Read for Transport {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Transport {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

impl Transport {
    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(d),
            Self::Tls(s) => s.get_ref().set_read_timeout(d),
        }
    }

    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(d),
            Self::Tls(s) => s.get_ref().set_write_timeout(d),
        }
    }

    pub fn set_nodelay(&self, on: bool) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_nodelay(on),
            Self::Tls(s) => s.get_ref().set_nodelay(on),
        }
    }

    pub fn leaf_cert_der(&self) -> Option<&[u8]> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(s) => s.leaf_cert_der(),
        }
    }

    pub fn shutdown(&mut self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Self::Tls(s) => {
                s.send_close_notify();
                let _ = s.get_ref().shutdown(std::net::Shutdown::Both);
            }
        }
    }

    pub fn is_alive_probe(&mut self) -> bool {
        match self {
            Self::Plain(s) => {
                if s.set_nonblocking(true).is_err() {
                    return false;
                }
                let mut probe = [0u8; 1];
                let alive = match s.peek(&mut probe) {
                    Ok(_) => false,
                    Err(e) => e.kind() == io::ErrorKind::WouldBlock,
                };
                let _ = s.set_nonblocking(false);
                alive
            }
            Self::Tls(s) => s.is_alive_probe(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct MockPipe {
        rx: Cursor<Vec<u8>>,
        tx: Vec<u8>,
    }

    impl Read for MockPipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for MockPipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn negative_record_overflow_and_downgrade_sentinel() {
        // 1. Record overflow (> 16 KiB + 256)
        let mut overflow_rec = vec![CT_HANDSHAKE, 0x03, 0x03, 0x45, 0x00];
        overflow_rec.resize(5 + 0x4500, 0);
        let pipe = MockPipe {
            rx: Cursor::new(overflow_rec),
            tx: Vec::new(),
        };
        let cfg = TlsConfig::new("example.com");
        assert!(matches!(
            connect_stream(pipe, &cfg),
            Err(TlsError::RemoteAlert {
                description: AlertDescription::RecordOverflow,
                ..
            })
        ));

        // 2. TLS 1.3 -> TLS 1.2 downgrade sentinel in ServerHello.random
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        let mut sh_rand = [0x11u8; 32];
        sh_rand[24..].copy_from_slice(b"DOWNGRD\x01");
        sh_body.extend_from_slice(&sh_rand);
        sh_body.push(0); // session_id len
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes()); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        sh_body.push(0); // compression
        let hs = wrap_handshake(crate::native::tls::handshake::HT_SERVER_HELLO, &sh_body);
        let mut rec = vec![CT_HANDSHAKE, 0x03, 0x03, (hs.len() >> 8) as u8, (hs.len() & 0xff) as u8];
        rec.extend_from_slice(&hs);

        let pipe2 = MockPipe {
            rx: Cursor::new(rec),
            tx: Vec::new(),
        };
        assert!(matches!(
            connect_stream(pipe2, &cfg),
            Err(TlsError::RemoteAlert {
                description: AlertDescription::IllegalParameter,
                ..
            })
        ));

        // 3. Truncated / garbage handshake never panics
        for len in 0..16 {
            let garbage = vec![CT_HANDSHAKE; len];
            let p = MockPipe {
                rx: Cursor::new(garbage),
                tx: Vec::new(),
            };
            assert!(std::panic::catch_unwind(|| connect_stream(p, &cfg).is_err()).is_ok());
        }
    }

    #[test]
    fn negative_bad_record_mac_and_missing_close_notify() {
        use crate::native::tls::crypto::gcm::AesGcm;
        use crate::native::tls::record::AeadCipher;
        use crate::native::tls::record::CipherState;

        let key = [0x42u8; 16];
        let iv = [0x11u8; 12];
        let cipher = AeadCipher::AesGcm(Box::new(AesGcm::new(&key).unwrap()));

        // 1. Truncation attack: EOF without close_notify
        let pipe_eof = MockPipe {
            rx: Cursor::new(Vec::new()),
            tx: Vec::new(),
        };
        let mut tls_eof = TlsStream {
            inner: pipe_eof,
            record: RecordLayer::new(),
            hs_reader: HandshakeReader::new(),
            app_buf: Vec::new(),
            app_pos: 0,
            eof_clean: false,
            alpn: None,
            leaf_cert_der: None,
            tls13_secrets: None,
            peer_key_updates: 0,
            session: None,
            resumed: false,
        };
        tls_eof.record.read_state = CipherState::Tls13 {
            cipher: cipher.clone(),
            iv,
            seq: 0,
        };
        let mut buf = [0u8; 16];
        let err = tls_eof.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // 2. Corrupted AEAD tag -> BadRecordMac
        let mut bad_rec = vec![CT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x15];
        bad_rec.extend_from_slice(&[0xaa; 21]);
        let pipe_mac = MockPipe {
            rx: Cursor::new(bad_rec),
            tx: Vec::new(),
        };
        let mut tls_mac = TlsStream {
            inner: pipe_mac,
            record: RecordLayer::new(),
            hs_reader: HandshakeReader::new(),
            app_buf: Vec::new(),
            app_pos: 0,
            eof_clean: false,
            alpn: None,
            leaf_cert_der: None,
            tls13_secrets: None,
            peer_key_updates: 0,
            session: None,
            resumed: false,
        };
        tls_mac.record.read_state = CipherState::Tls13 {
            cipher: cipher.clone(),
            iv,
            seq: 0,
        };
        let err_mac = tls_mac.read(&mut buf).unwrap_err();
        assert_eq!(err_mac.kind(), io::ErrorKind::InvalidData);

        // 3. Forged plaintext close_notify alert rejected in both TLS 1.3 and TLS 1.2 encrypted states
        let forged_close_notify = [CT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        let mut tls13_forged = TlsStream {
            inner: MockPipe {
                rx: Cursor::new(forged_close_notify.to_vec()),
                tx: Vec::new(),
            },
            record: RecordLayer::new(),
            hs_reader: HandshakeReader::new(),
            app_buf: Vec::new(),
            app_pos: 0,
            eof_clean: false,
            alpn: None,
            leaf_cert_der: None,
            tls13_secrets: None,
            peer_key_updates: 0,
            session: None,
            resumed: false,
        };
        tls13_forged.record.read_state = CipherState::Tls13 {
            cipher: cipher.clone(),
            iv,
            seq: 0,
        };
        assert_eq!(
            tls13_forged.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let mut tls12_forged = TlsStream {
            inner: MockPipe {
                rx: Cursor::new(forged_close_notify.to_vec()),
                tx: Vec::new(),
            },
            record: RecordLayer::new(),
            hs_reader: HandshakeReader::new(),
            app_buf: Vec::new(),
            app_pos: 0,
            eof_clean: false,
            alpn: None,
            leaf_cert_der: None,
            tls13_secrets: None,
            peer_key_updates: 0,
            session: None,
            resumed: false,
        };
        tls12_forged.record.read_state = CipherState::Tls12 {
            cipher: cipher.clone(),
            implicit_iv: [0x22; 4],
            seq: 0,
            is_chacha: false,
            chacha_iv: [0; 12],
        };
        assert_eq!(
            tls12_forged.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 4. Unencrypted TLS 1.3 ChangeCipherSpec limited by budget
        let ccs_rec = [
            crate::native::tls::record::CT_CHANGE_CIPHER_SPEC,
            0x03,
            0x03,
            0x00,
            0x01,
            0x01,
        ];
        let mut tls13_ccs_zero = RecordLayer::new();
        tls13_ccs_zero.read_state = CipherState::Tls13 {
            cipher: cipher.clone(),
            iv,
            seq: 0,
        };
        let mut cur_zero = Cursor::new(ccs_rec);
        assert!(tls13_ccs_zero.read_record(&mut cur_zero).is_err());

        let mut tls13_ccs_one = RecordLayer::new();
        tls13_ccs_one.read_state = CipherState::Tls13 {
            cipher,
            iv,
            seq: 0,
        };
        tls13_ccs_one.set_tls13_ccs_budget(1);
        let two_ccs = [ccs_rec.as_slice(), ccs_rec.as_slice()].concat();
        let mut cur_two = Cursor::new(two_ccs);
        assert_eq!(
            tls13_ccs_one.read_record(&mut cur_two).unwrap().0,
            crate::native::tls::record::CT_CHANGE_CIPHER_SPEC
        );
        assert!(tls13_ccs_one.read_record(&mut cur_two).is_err());

        // 5. KeyUpdate flooding rejected after MAX_TLS13_KEY_UPDATES
        let mut tls_ku = TlsStream {
            inner: MockPipe {
                rx: Cursor::new(Vec::new()),
                tx: Vec::new(),
            },
            record: RecordLayer::new(),
            hs_reader: HandshakeReader::new(),
            app_buf: Vec::new(),
            app_pos: 0,
            eof_clean: false,
            alpn: None,
            leaf_cert_der: None,
            tls13_secrets: None,
            peer_key_updates: 0,
            session: None,
            resumed: false,
        };
        let single_ku = wrap_handshake(HT_KEY_UPDATE, &[0]);
        for _ in 0..MAX_TLS13_KEY_UPDATES {
            tls_ku.handle_post_handshake_bytes(&single_ku).unwrap();
        }
        assert!(tls_ku.handle_post_handshake_bytes(&single_ku).is_err());
    }

    #[test]
    fn fuzz_like_parsers_never_panic() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let run_all = |data: &[u8]| {
            assert!(std::panic::catch_unwind(|| {
                let _ = crate::native::tls::handshake::parse_server_hello(data);
                let _ = crate::native::tls::handshake::parse_encrypted_extensions(data);
                let _ = crate::native::tls::handshake::parse_tls13_certificate(data);
                let _ = crate::native::tls::handshake::parse_certificate_verify(data);
                let _ = crate::native::tls::handshake::parse_new_session_ticket(data);
                let _ = crate::native::tls::x509::parse_x509(data);
                let mut dr = crate::native::tls::asn1::DerReader::new(data);
                let _ = dr.read_tlv();
                let _ = crate::native::tls::pem::decode_pem_certificates(data);
                let _ = crate::native::tls::pem::decode_pem_blocks(data, "PUBLIC KEY");
            })
            .is_ok());
        };

        for iter in 0..500 {
            let len = (iter % 128) + 1;
            let data: Vec<u8> = (0..len).map(|_| (next_u64() & 0xff) as u8).collect();
            run_all(&data);
        }

        const LEAF_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----
MIICTTCCATWgAwIBAgIUUyga0QIGoICm57u1SK6sHSMtwn0wDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVGVzdCBJbnRlcm1lZGlhdGUgQ0EwHhcNMjYxMTIwMDk1
OTA2WhcNMjcxMTIwMDk1OTA2WjAfMR0wGwYDVQQDDBR3cm9uZy1jbi5leGFtcGxl
LmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGLj42fKG35KYOPFQhAkMZHp
lTCFecF8CRImk646wW4ovPesV0z9EFUGeLk+L1c/d0kNwdILrBGj+jKl8FHfwS+j
TDBKMDMGA1UdEQQsMCqCD2FwaS5leGFtcGxlLmNvbYIRKi5zdmMuZXhhbXBsZS5j
b22HBH8AAAEwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggEB
AJqhNeu4JKXhlib1OjpGZpWNsDfd2dc/69g3a57EylNQUo6dKHiAL256yaBugNzE
zR3bJkA3P2xABDNYIYvAAoH8wUWV50BbKxsk+hAya1MqkW9DPKLqmcoasq3oggRn
fecqvi104iPGM86+vV7/J1pq6nGehVws++FFQkIfSSkrpdrzO6jgoa2R2WbDDTuB
4RIf6gyHFqbQCHx4+pewdSysMEOeLIwb/FhfDFVLf9BfzArgGqbODEVbhYZPolLr
Q6AKUwv0rmkneLZwLAAzELbiMeCpnk4DBmDjcua3zkj9g9Xph2wZAmw9q5fZD2YR
WXzLvyx+jgyLFnWKSF7Qj3o=
-----END CERTIFICATE-----";
        let leaf_der = crate::native::tls::pem::decode_pem_certificates(LEAF_PEM)
            .unwrap()
            .pop()
            .unwrap();
        let pubkey_pem = b"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n";
        let server_hello_seed: Vec<u8> = vec![
            0x03, 0x03, // legacy_version TLS 1.2
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
            0x00, // session_id_len
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0x00, // compression
            0x00, 0x06, // extensions len
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
        ];
        let mut deep_seq = vec![0x04u8, 0x01, 0x00];
        for _ in 0..32 {
            let mut next = vec![0x30u8, deep_seq.len() as u8];
            next.extend_from_slice(&deep_seq);
            deep_seq = next;
        }

        let structured_seeds: [&[u8]; 4] = [&leaf_der, LEAF_PEM, &server_hello_seed, &deep_seq];
        let mut pem_pool = Vec::with_capacity(structured_seeds.len() + 1);
        pem_pool.extend_from_slice(&structured_seeds);
        pem_pool.push(pubkey_pem.as_slice());

        for iter in 0..1000usize {
            let base = pem_pool[iter % pem_pool.len()];
            let mut mutated = base.to_vec();
            match next_u64() % 3 {
                0 => {
                    let cut = (next_u64() as usize) % (mutated.len() + 1);
                    mutated.truncate(cut);
                }
                1 => {
                    let flips = ((next_u64() % 4) + 1) as usize;
                    for _ in 0..flips {
                        let idx = (next_u64() as usize) % mutated.len().max(1);
                        mutated[idx] ^= 1u8 << ((next_u64() % 8) as u8);
                    }
                }
                _ => {
                    let idx = (next_u64() as usize) % mutated.len().max(1);
                    mutated[idx] = (next_u64() & 0xff) as u8;
                }
            }
            run_all(&mutated);
        }
        run_all(&deep_seq);
    }

    #[test]
    fn openssl_s_server_tls13_and_tls12_interop() {
        use std::process::{Command, Stdio};
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("conduit_tls_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let key_path = tmp.join("srv.key");
        let crt_path = tmp.join("srv.crt");
        let ext_path = tmp.join("srv.ext");
        std::fs::write(&ext_path, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();

        let ok = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", key_path.to_str().unwrap(),
                "-out", crt_path.to_str().unwrap(),
                "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            let _ = std::fs::remove_dir_all(&tmp);
            return;
        }

        let Ok(probe) = std::net::TcpListener::bind("127.0.0.1:0") else {
            return; // Loopback sockets disabled in sandbox
        };
        drop(probe);

        struct OpenSslServer(std::process::Child);
        impl Drop for OpenSslServer {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        for (ver_flag, min_ver, cipher_flag, group) in [
            (
                "-tls1_3",
                TlsVersion::Tls13,
                ("-ciphersuites", "TLS_AES_128_GCM_SHA256"),
                "X25519",
            ),
            (
                "-tls1_3",
                TlsVersion::Tls13,
                ("-ciphersuites", "TLS_AES_256_GCM_SHA384"),
                "P-256",
            ),
            (
                "-tls1_3",
                TlsVersion::Tls13,
                ("-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"),
                "X25519",
            ),
            (
                "-tls1_2",
                TlsVersion::Tls12,
                ("-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"),
                "X25519",
            ),
            (
                "-tls1_2",
                TlsVersion::Tls12,
                ("-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305"),
                "X25519",
            ),
        ] {
            let port = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            let address = format!("127.0.0.1:{port}");
            let start_server = || {
                OpenSslServer(
                    Command::new("openssl")
                        .args(["s_server", "-accept", &address, "-cert"])
                        .arg(&crt_path)
                        .arg("-key")
                        .arg(&key_path)
                        .args([
                            "-www",
                            ver_flag,
                            cipher_flag.0,
                            cipher_flag.1,
                            "-groups",
                            group,
                            "-alpn",
                            "http/1.1,example",
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .expect("spawn openssl s_server"),
                )
            };
            let connect_tcp = || {
                for _ in 0..50 {
                    match TcpStream::connect(&address) {
                        Ok(tcp) => {
                            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            return tcp;
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
                panic!("connect to OpenSSL at {address}");
            };
            let request = |cfg: &TlsConfig, resumed, alpn| {
                let mut tls = connect(connect_tcp(), cfg).unwrap_or_else(|e| {
                    panic!(
                        "handshake failed for {ver_flag} {} ({group}): {e}",
                        cipher_flag.1
                    )
                });
                assert_eq!(
                    tls.is_resumed(),
                    resumed,
                    "{ver_flag} {} ({group})",
                    cipher_flag.1
                );
                assert_eq!(tls.alpn_protocol(), alpn);
                tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
                let mut resp = String::new();
                tls.read_to_string(&mut resp).unwrap();
                assert!(
                    resp.contains("HTTP/1.0 200 ok"),
                    "unexpected response: {resp}"
                );
                tls.leaf_cert_der().unwrap().to_vec()
            };

            let mut cfg = TlsConfig::new("localhost");
            cfg.roots = RootSource::File(crt_path.clone());
            cfg.min_version = min_ver;
            cfg.alpn.push(b"http/1.1");
            let server = start_server();
            let is_tls13 = min_ver == TlsVersion::Tls13;
            // TLS 1.2 ALPN is not exposed by this client.
            let alpn = is_tls13.then_some(b"http/1.1".as_slice());
            let original_leaf = request(&cfg, false, alpn);
            assert_eq!(request(&cfg, is_tls13, alpn), original_leaf);

            if cipher_flag.1 == "TLS_AES_128_GCM_SHA256" || !is_tls13 {
                // SPKI / certificate SHA-256 pinning (TLS 1.3 & TLS 1.2)
                let cert_pin = crate::native::crypto::sha256_bytes(&original_leaf);
                let spki_pin = crate::native::crypto::sha256_bytes(
                    crate::native::tls::x509::parse_x509(&original_leaf)
                        .unwrap()
                        .spki_raw,
                );
                let mut pinned = cfg.clone();
                pinned.pin_sha256 = vec![spki_pin];
                assert_eq!(request(&pinned, false, alpn), original_leaf);
                assert_eq!(request(&pinned, is_tls13, alpn), original_leaf);

                let mut self_signed_pinned = TlsConfig::new("localhost");
                self_signed_pinned.verify = VerifyMode::Disable;
                self_signed_pinned.min_version = min_ver;
                self_signed_pinned.pin_sha256 = vec![cert_pin];
                assert!(connect(connect_tcp(), &self_signed_pinned).is_ok());

                let mut wrong_pin = cfg.clone();
                wrong_pin.pin_sha256 = vec![[0xAA; 32]];
                let Err(err) = connect(connect_tcp(), &wrong_pin) else {
                    panic!("expected pin mismatch failure");
                };
                assert!(err.is_certificate_error(), "expected cert error, got {err}");
            }

            if cipher_flag.1 == "TLS_AES_128_GCM_SHA256" {
                let mut other = cfg.clone();
                other.verify = VerifyMode::VerifyCa;
                request(&other, false, alpn);
                other = cfg.clone();
                other.alpn = vec![b"example"];
                request(&other, false, Some(b"example"));
                other = cfg.clone();
                other.roots = RootSource::Inline(Vec::new());
                assert!(connect(connect_tcp(), &other).is_err());

                // A new server process cannot decrypt the old ticket.
                // It should perform a full certificate handshake on the same socket.
                drop(server);
                let _server = start_server();
                assert_eq!(request(&cfg, false, alpn), original_leaf);
                assert_eq!(request(&cfg, true, alpn), original_leaf);
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn record_layer_in_place_roundtrip_and_chunked_streaming() {
        use crate::native::tls::crypto::chacha_poly::ChaCha20Poly1305;
        use crate::native::tls::crypto::gcm::AesGcm;
        use crate::native::tls::record::{AeadCipher, CipherState, MAX_PLAINTEXT};

        struct OneByteReader {
            data: Vec<u8>,
            pos: usize,
        }
        impl Read for OneByteReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }
        impl Write for OneByteReader {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let key16 = [0x42u8; 16];
        let key32 = [0x24u8; 32];
        let iv12 = [0x11u8; 12];
        let imp4 = [0x33u8; 4];

        let aes_state = CipherState::Tls13 {
            cipher: AeadCipher::AesGcm(Box::new(AesGcm::new(&key16).unwrap())),
            iv: iv12,
            seq: 0,
        };
        let cc_state = CipherState::Tls13 {
            cipher: AeadCipher::ChaCha20Poly1305(ChaCha20Poly1305::new(key32)),
            iv: iv12,
            seq: 0,
        };
        let tls12_aes_state = CipherState::Tls12 {
            cipher: AeadCipher::AesGcm(Box::new(AesGcm::new(&key16).unwrap())),
            implicit_iv: imp4,
            seq: 0,
            is_chacha: false,
            chacha_iv: [0; 12],
        };
        let tls12_cc_state = CipherState::Tls12 {
            cipher: AeadCipher::ChaCha20Poly1305(ChaCha20Poly1305::new(key32)),
            implicit_iv: [0; 4],
            seq: 0,
            is_chacha: true,
            chacha_iv: iv12,
        };

        let payloads: Vec<Vec<u8>> = vec![
            b"hello world".to_vec(),
            vec![0xabu8; 4097],
            vec![0x5cu8; MAX_PLAINTEXT],
            b"tail".to_vec(),
        ];

        for (label, state) in [
            ("tls13-aes", aes_state),
            ("tls13-chacha", cc_state),
            ("tls12-aes", tls12_aes_state),
            ("tls12-chacha", tls12_cc_state),
        ] {
            let mut tx = RecordLayer::new();
            tx.write_state = state.clone();
            let mut wire = Vec::new();
            for p in &payloads {
                tx.write_record(&mut wire, CT_APPLICATION_DATA, p).unwrap();
            }
            tx.write_record(&mut wire, CT_ALERT, &[1, 0]).unwrap();

            // 1. 1-byte chunked reader + 7-byte caller buffer (exercises spill into app_buf & compaction)
            let mut tls_small = TlsStream {
                inner: OneByteReader {
                    data: wire.clone(),
                    pos: 0,
                },
                record: RecordLayer::new(),
                hs_reader: HandshakeReader::new(),
                app_buf: Vec::new(),
                app_pos: 0,
                eof_clean: false,
                alpn: None,
                leaf_cert_der: None,
                tls13_secrets: None,
                peer_key_updates: 0,
                session: None,
                resumed: false,
            };
            tls_small.record.read_state = state.clone();
            let mut got_small = Vec::new();
            let mut small_buf = [0u8; 7];
            loop {
                let n = tls_small.read(&mut small_buf).unwrap();
                if n == 0 {
                    break;
                }
                got_small.extend_from_slice(&small_buf[..n]);
            }
            let expected: Vec<u8> = payloads.iter().flatten().copied().collect();
            assert_eq!(got_small, expected, "small buf mismatch for {label}");

            // 2. Full buffer read (pipelined records, exercises direct copy into caller buffer)
            let mut tls_large = TlsStream {
                inner: MockPipe {
                    rx: Cursor::new(wire),
                    tx: Vec::new(),
                },
                record: RecordLayer::new(),
                hs_reader: HandshakeReader::new(),
                app_buf: Vec::new(),
                app_pos: 0,
                eof_clean: false,
                alpn: None,
                leaf_cert_der: None,
                tls13_secrets: None,
                peer_key_updates: 0,
                session: None,
                resumed: false,
            };
            tls_large.record.read_state = state;
            let mut got_large = Vec::new();
            let mut large_buf = vec![0u8; 32 * 1024];
            loop {
                let n = tls_large.read(&mut large_buf).unwrap();
                if n == 0 {
                    break;
                }
                got_large.extend_from_slice(&large_buf[..n]);
            }
            assert_eq!(got_large, expected, "large buf mismatch for {label}");
        }
    }

    #[test]
    fn loopback_host_check_excludes_rfc1918_and_docker_hostnames() {
        for lb in ["localhost", "LOCALHOST.", "127.0.0.1", "127.0.1.9", "::1", "[::1]", "::ffff:127.0.0.1"] {
            assert!(is_loopback_host(lb), "{lb} must be treated as loopback");
        }
        for remote in ["10.0.0.1", "172.17.0.2", "192.168.1.50", "db", "postgres.internal", "8.8.8.8", "fd00::1"] {
            assert!(!is_loopback_host(remote), "{remote} must NOT be exempted as loopback");
        }
    }

    #[test]
    #[ignore = "requires network access"]
    fn live_https_tls_smoke_test() {
        for host in ["example.com", "www.cloudflare.com", "github.com"] {
            let addr = format!("{host}:443");
            let tcp = TcpStream::connect(&addr).expect("connect");
            let mut cfg = TlsConfig::new(host);
            cfg.alpn = vec![b"http/1.1"];
            let mut tls = connect(tcp, &cfg).expect("TLS handshake");
            let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            tls.write_all(req.as_bytes()).unwrap();
            let mut resp = Vec::new();
            let _ = tls.read_to_end(&mut resp);
            let head = String::from_utf8_lossy(&resp);
            assert!(head.starts_with("HTTP/1."), "unexpected response from {host}: {head}");
        }
    }
}
