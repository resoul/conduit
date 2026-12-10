use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use conduit::frontend::compile_source;
use conduit::native::crypto::decode_base64_bytes;
use conduit::vm::value::Obj;
use conduit::vm::{Permissions, Vm};

#[derive(Default)]
struct RecordedSession {
    commands: Vec<String>,
    rcpts: Vec<String>,
    data_payloads: Vec<String>,
}

struct FakeSmtpConfig {
    ehlo_lines: Vec<String>,
    reject_mail_from: bool,
    reject_rcpt_matching: Option<String>,
    reject_data_cmd: bool,
    reject_data_end: bool,
    fail_rset: bool,
    drop_during_mail_from: bool,
    stall_after_greeting: bool,
    long_server_error: bool,
}

impl Default for FakeSmtpConfig {
    fn default() -> Self {
        Self {
            ehlo_lines: vec!["250-fake-smtp".to_string(), "250 SIZE 1048576".to_string()],
            reject_mail_from: false,
            reject_rcpt_matching: None,
            reject_data_cmd: false,
            reject_data_end: false,
            fail_rset: false,
            drop_during_mail_from: false,
            stall_after_greeting: false,
            long_server_error: false,
        }
    }
}

fn spawn_fake_smtp(
    cfg: FakeSmtpConfig,
) -> (
    u16,
    Arc<Mutex<RecordedSession>>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(RecordedSession::default()));
    let rec_srv = Arc::clone(&recorded);
    let handle = std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let _ = writer.write_all(b"220 fake.local ESMTP ready\r\n");
        let _ = writer.flush();
        if cfg.stall_after_greeting {
            std::thread::sleep(Duration::from_millis(250));
            return;
        }
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
            rec_srv.lock().unwrap().commands.push(trimmed.clone());
            if trimmed.starts_with("EHLO ") {
                for l in &cfg.ehlo_lines {
                    let _ = writer.write_all(l.as_bytes());
                    let _ = writer.write_all(b"\r\n");
                }
            } else if trimmed.starts_with("MAIL FROM:") {
                if cfg.drop_during_mail_from {
                    break;
                }
                if cfg.reject_mail_from {
                    if cfg.long_server_error {
                        let msg = format!("550 {}\r\n", "X".repeat(400));
                        let _ = writer.write_all(msg.as_bytes());
                    } else {
                        let _ = writer.write_all(b"550 Sender\tblocked\r\n");
                    }
                } else {
                    let _ = writer.write_all(b"250 2.1.0 Ok\r\n");
                }
            } else if trimmed.starts_with("RCPT TO:") {
                rec_srv.lock().unwrap().rcpts.push(trimmed.clone());
                if cfg
                    .reject_rcpt_matching
                    .as_ref()
                    .is_some_and(|pat| trimmed.contains(pat))
                {
                    let _ = writer.write_all(b"550 5.1.1 User unknown\r\n");
                } else {
                    let _ = writer.write_all(b"250 2.1.5 Ok\r\n");
                }
            } else if trimmed == "DATA" {
                if cfg.reject_data_cmd {
                    let _ = writer.write_all(b"451 Temporary local error\r\n");
                } else {
                    let _ = writer.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n");
                    let _ = writer.flush();
                    let mut body = String::new();
                    loop {
                        let mut bline = String::new();
                        if reader.read_line(&mut bline).unwrap_or(0) == 0 {
                            return;
                        }
                        if bline == ".\r\n" {
                            break;
                        }
                        body.push_str(&bline);
                    }
                    rec_srv.lock().unwrap().data_payloads.push(body);
                    if cfg.reject_data_end {
                        let _ = writer.write_all(b"554 Message rejected\r\n");
                    } else {
                        let _ = writer.write_all(b"250 2.0.0 Queued\r\n");
                    }
                }
            } else if trimmed == "RSET" {
                if cfg.fail_rset {
                    let _ = writer.write_all(b"421 Service closing\r\n");
                } else {
                    let _ = writer.write_all(b"250 2.0.0 Flushed\r\n");
                }
            } else if trimmed == "QUIT" {
                let _ = writer.write_all(b"221 2.0.0 Bye\r\n");
                let _ = writer.flush();
                break;
            }
            let _ = writer.flush();
            line.clear();
        }
    });
    (port, recorded, handle)
}

#[test]
fn mail_loopback_multi_send_multipart_bcc_and_attachments() {
    let (port, recorded, srv) = spawn_fake_smtp(FakeSmtpConfig::default());
    let src = r#"
        import * as mail from "cdt.mail"

        export func run_mail(url: String) -> String | mail.MailError {
            client := mail.connect(url, mail.Address(email: "noreply@example.com", name: "Mailer"))?
            defer client.close()

            msg1 := mail.Message(
                to: [mail.Address(email: "alice@example.com")],
                subject: "Plain",
                text: "Hello plain\n.leadingdot",
            )
            client.send(msg1)?

            att_inline := mail.Attachment(
                filename: "pixel.png",
                content_type: "image/png",
                data: Bytes([137, 80, 78, 71]),
                content_id: "px1",
            )
            att_file := mail.Attachment(
                filename: "secret data.txt",
                content_type: "text/plain",
                data: Bytes("PAYLOAD-XYZ-BYTES"),
            )
            msg2 := mail.Message(
                to: [mail.Address(email: "bob@example.com", name: "Боб")],
                cc: [mail.Address(email: "carol@example.com")],
                bcc: [mail.Address(email: "audit-bcc@example.com")],
                reply_to: [mail.Address(email: "reply@example.com")],
                subject: "Отчёт",
                text: "Text body",
                html: "<p>HTML <img src=\"cid:px1\"></p>",
                attachments: [att_inline, att_file],
            )
            client.send(msg2)?
            client.close()
            client.close()
            return "sent-two"
        }
    "#;
    let module = compile_source(src).unwrap();
    let fid = module.func_id("run_mail").unwrap();
    let url = format!("smtp://127.0.0.1:{port}?starttls=none");
    let out = Vm::new()
        .call_obj(&module, fid, &[], &[Obj::str(url)])
        .unwrap();
    assert_eq!(out, Obj::str("sent-two"));
    srv.join().unwrap();

    let rec = recorded.lock().unwrap();
    let ehlo_count = rec.commands.iter().filter(|c| c.starts_with("EHLO ")).count();
    assert_eq!(ehlo_count, 1, "EHLO should run once on connect, not per send");
    assert_eq!(rec.commands.last().map(String::as_str), Some("QUIT"));
    assert_eq!(rec.data_payloads.len(), 2);

    assert!(rec.data_payloads[0].contains("Hello plain\r\n..leadingdot\r\n"));

    assert!(rec.rcpts.iter().any(|r| r == "RCPT TO:<audit-bcc@example.com>"));
    let second = &rec.data_payloads[1];
    assert!(!second.contains("audit-bcc@example.com"), "BCC leaked into DATA headers");
    assert!(second.contains("Reply-To: reply@example.com\r\n"));
    assert!(second.contains("Cc: carol@example.com\r\n"));
    assert!(second.contains("=?UTF-8?B?"));
    assert!(second.contains("Content-ID: <px1>\r\n"));
    let encoded_payload = conduit::native::crypto::encode_base64(b"PAYLOAD-XYZ-BYTES");
    assert!(second.contains(&encoded_payload));
    assert_eq!(decode_base64_bytes(&encoded_payload).unwrap(), b"PAYLOAD-XYZ-BYTES");
}

#[test]
fn mail_loopback_rcpt_rset_recovery_and_broken_client_state() {
    // 1. One RCPT rejected -> RSET, no DATA sent, second send succeeds on same client.
    let (port, recorded, srv) = spawn_fake_smtp(FakeSmtpConfig {
        reject_rcpt_matching: Some("bad@example.com".to_string()),
        ..Default::default()
    });
    let src = r#"
        import * as mail from "cdt.mail"

        export func test_rset(url: String) -> String | mail.MailError {
            client := mail.connect(url, mail.Address(email: "from@example.com"))?
            defer client.close()

            bad_msg := mail.Message(
                to: [
                    mail.Address(email: "good@example.com"),
                    mail.Address(email: "bad@example.com"),
                ],
                subject: "Rejected",
                text: "secret-body-never-in-err",
            )
            first := switch client.send(bad_msg) {
                case mail.MailError(e): "{e.kind}:{e.stage}:{e.smtp_code}"
                case _: "unexpected-ok"
            }

            good_msg := mail.Message(
                to: [mail.Address(email: "good@example.com")],
                subject: "Recovered",
                text: "after rset",
            )
            client.send(good_msg)?
            return first
        }
    "#;
    let module = compile_source(src).unwrap();
    let fid = module.func_id("test_rset").unwrap();
    let url = format!("smtp://127.0.0.1:{port}?starttls=none");
    let out = Vm::new()
        .call_obj(&module, fid, &[], &[Obj::str(url)])
        .unwrap();
    assert_eq!(out, Obj::str("recipient_rejected:rcpt_to:550"));
    srv.join().unwrap();

    let rec = recorded.lock().unwrap();
    assert_eq!(rec.data_payloads.len(), 1);
    assert!(rec.commands.iter().any(|c| c == "RSET"));

    // 2. Failed RSET / disconnect marks client broken -> subsequent send returns closed; sanitized error omits body/URL.
    let (port2, _rec2, srv2) = spawn_fake_smtp(FakeSmtpConfig {
        reject_mail_from: true,
        fail_rset: true,
        long_server_error: true,
        ..Default::default()
    });
    let src_closed = r#"
        import * as mail from "cdt.mail"

        export func test_broken(url: String) -> String | mail.MailError {
            client := mail.connect(url, mail.Address(email: "from@example.com"))?
            defer client.close()
            msg := mail.Message(
                to: [mail.Address(email: "to@example.com")],
                subject: "Sub",
                text: "CONFIDENTIAL_BODY_TOKEN",
            )
            e1 := switch client.send(msg) {
                case mail.MailError(e): "{e.kind}:{e.stage}:{e.smtp_code}:{e.message}"
                case _: "ok"
            }
            e2 := switch client.send(msg) {
                case mail.MailError(e): "{e.kind}"
                case _: "ok"
            }
            client.close()
            e3 := switch client.send(msg) {
                case mail.MailError(e): "{e.kind}"
                case _: "ok"
            }
            return e1 + "|" + e2 + "|" + e3
        }
    "#;
    let mod_closed = compile_source(src_closed).unwrap();
    let url2 = format!("smtp://127.0.0.1:{port2}?starttls=none");
    let res2 = Vm::new()
        .call_obj(
            &mod_closed,
            mod_closed.func_id("test_broken").unwrap(),
            &[],
            &[Obj::str(url2.clone())],
        )
        .unwrap();
    srv2.join().unwrap();
    let s2 = match res2 {
        Obj::Str(s) => s.as_str().to_string(),
        other => panic!("expected String, got {other:?}"),
    };
    let parts: Vec<&str> = s2.split('|').collect();
    assert_eq!(parts[1], "closed");
    assert_eq!(parts[2], "closed");
    assert!(parts[0].starts_with("smtp_rejected:mail_from:550:"));
    assert!(parts[0].len() < 320, "server error message was not bounded: {}", parts[0].len());
    assert!(!s2.contains("CONFIDENTIAL_BODY_TOKEN"));
    assert!(!s2.contains(&url2));

    // 3. Server SIZE exceeded and timeout -> error kinds size / timeout + closed on reuse.
    let (port3, _rec3, srv3) = spawn_fake_smtp(FakeSmtpConfig {
        ehlo_lines: vec!["250-fake".to_string(), "250 SIZE 1200".to_string()],
        ..Default::default()
    });
    let url3 = format!("smtp://127.0.0.1:{port3}?starttls=none&max_message_bytes=2048");
    let src_size = r#"
        import * as mail from "cdt.mail"
        export func send_big(url: String, body: String) -> String {
            switch mail.connect(url, mail.Address(email: "from@example.com")) {
                case mail.MailError(e): return "{e.kind}:{e.stage}"
                case mail.Client(client):
                    defer client.close()
                    msg := mail.Message(
                        to: [mail.Address(email: "to@example.com")],
                        subject: "Big",
                        text: body,
                    )
                    return switch client.send(msg) {
                        case mail.MailError(e): "{e.kind}:{e.stage}"
                        case _: "ok"
                    }
            }
        }
    "#;
    let mod_size = compile_source(src_size).unwrap();
    let res3 = Vm::new()
        .call_obj(
            &mod_size,
            mod_size.func_id("send_big").unwrap(),
            &[],
            &[Obj::str(url3), Obj::str("A".repeat(1500))],
        )
        .unwrap();
    assert_eq!(res3, Obj::str("message_too_large:data"));
    srv3.join().unwrap();

    // 4. Unexpected drop during MAIL FROM -> connect; read timeout during EHLO -> timeout.
    let (port4, _rec4, srv4) = spawn_fake_smtp(FakeSmtpConfig {
        drop_during_mail_from: true,
        ..Default::default()
    });
    let url4 = format!("smtp://127.0.0.1:{port4}?starttls=none&timeout_ms=500");
    let res4 = Vm::new()
        .call_obj(
            &mod_size,
            mod_size.func_id("send_big").unwrap(),
            &[],
            &[Obj::str(url4), Obj::str("hi")],
        )
        .unwrap();
    assert_eq!(res4, Obj::str("connect:mail_from"));
    srv4.join().unwrap();

    let (port5, _rec5, srv5) = spawn_fake_smtp(FakeSmtpConfig {
        stall_after_greeting: true,
        ..Default::default()
    });
    let url5 = format!("smtp://127.0.0.1:{port5}?starttls=none&timeout_ms=60");
    let res5 = Vm::new()
        .call_obj(
            &mod_size,
            mod_size.func_id("send_big").unwrap(),
            &[],
            &[Obj::str(url5), Obj::str("hi")],
        )
        .unwrap();
    assert_eq!(res5, Obj::str("timeout:ehlo"));
    srv5.join().unwrap();

    // 5. Permissions enforcement via Permissions::deny_all.
    let res_denied = Vm::with_permissions(Permissions::deny_all())
        .call_obj(
            &mod_size,
            mod_size.func_id("send_big").unwrap(),
            &[],
            &[Obj::str("smtp://127.0.0.1:2525?starttls=none"), Obj::str("hi")],
        )
        .unwrap();
    assert_eq!(res_denied, Obj::str("permission_denied:connect"));
}

#[test]
fn mail_implicit_tls_openssl_interop_optional() {
    use std::process::{Command, Stdio};

    // Windows OpenSSL `s_server` without `-www` cannot `select()` on a piped non-console stdin.
    if cfg!(windows) || Command::new("openssl").arg("version").output().is_err() {
        return;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("conduit_mail_tls_{nanos}"));
    std::fs::create_dir_all(&tmp).unwrap();
    let key_path = tmp.join("key.pem");
    let cert_path = tmp.join("cert.pem");

    let cert_gen = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .output();
    let Ok(cert_out) = cert_gen else {
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    };
    if !cert_out.status.success() {
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    }

    // Reserve an ephemeral port, then hand it to openssl s_server.
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };

    // Derive leaf cert SHA-256 pin from DER bytes for pinning verification too.
    let der_out = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_path.to_str().unwrap(),
            "-outform",
            "DER",
        ])
        .output()
        .unwrap();
    let pin_hex: String = if der_out.status.success() {
        conduit::native::crypto::sha256_bytes(&der_out.stdout)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    } else {
        String::new()
    };

    let mut child = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            cert_path.to_str().unwrap(),
            "-key",
            key_path.to_str().unwrap(),
            "-naccept",
            "1",
            "-quiet",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut srv_in = child.stdin.take().unwrap();
    let srv_out = child.stdout.take().unwrap();
    let server_driver = std::thread::spawn(move || {
        // openssl s_server forwards stdin to the TLS peer as soon as the handshake completes.
        let _ = srv_in.write_all(b"220 tls.localhost ESMTP\r\n");
        let _ = srv_in.flush();
        let mut r = BufReader::new(srv_out);
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.starts_with("EHLO ") {
                let _ = srv_in.write_all(b"250-tls.localhost\r\n250 AUTH PLAIN\r\n");
            } else if trimmed.starts_with("AUTH PLAIN ") {
                let _ = srv_in.write_all(b"235 Authentication successful\r\n");
            } else if trimmed.starts_with("MAIL FROM:") || trimmed.starts_with("RCPT TO:") {
                let _ = srv_in.write_all(b"250 Ok\r\n");
            } else if trimmed == "DATA" {
                let _ = srv_in.write_all(b"354 Go ahead\r\n");
            } else if trimmed == "." {
                let _ = srv_in.write_all(b"250 Sent\r\n");
            } else if trimmed == "QUIT" {
                let _ = srv_in.write_all(b"221 Bye\r\n");
                let _ = srv_in.flush();
                break;
            }
            let _ = srv_in.flush();
            line.clear();
        }
    });

    let src = r#"
        import * as mail from "cdt.mail"
        export func send_tls(url: String) -> String | mail.MailError {
            c := mail.connect(url, mail.Address(email: "a@localhost"))?
            defer c.close()
            c.send(mail.Message(
                to: [mail.Address(email: "b@localhost")],
                subject: "TLS Ok",
                text: "Encrypted mail",
            ))?
            return "tls-ok"
        }
    "#;
    let module = compile_source(src).unwrap();
    let pin_q = if pin_hex.is_empty() {
        String::new()
    } else {
        format!("&sslpin=sha256:{pin_hex}")
    };
    let url = format!(
        "smtps://alice:pw@localhost:{port}?ca_file={}&tls_verify=full&timeout_ms=2000{pin_q}",
        cert_path.to_string_lossy()
    );
    let mut out = Obj::Empty;
    for _ in 0..20 {
        out = Vm::new()
            .call_obj(
                &module,
                module.func_id("send_tls").unwrap(),
                &[],
                &[Obj::str(url.clone())],
            )
            .unwrap();
        if out == Obj::str("tls-ok") {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert_eq!(out, Obj::str("tls-ok"));
    let _ = child.kill();
    let _ = child.wait();
    let _ = server_driver.join();
    let _ = std::fs::remove_dir_all(&tmp);
}
