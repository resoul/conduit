# `cdt.mail`

`cdt.mail` sends mail through SMTP using Conduit's built-in TCP and TLS implementations. It supports implicit TLS, required STARTTLS, SMTP AUTH after TLS, text and HTML bodies, recipient lists, MIME attachments, and small placeholder templates. It has no third-party runtime dependency.

## Connect

```conduit
import * as mail from "cdt.mail"
import * as env from "cdt.env"

url := env.require("SMTP_URL")?
sender := mail.Address(email: "notifications@example.com", name: "Notifications")
client := mail.connect(url, sender)?
defer client.close()
```

`mail.connect(url, default_from?) -> Client | MailError` accepts:

- `smtps://[user:password@]host[:465]` for implicit TLS.
- `smtp://[user:password@]host[:587]` for mandatory STARTTLS. If the server does not advertise STARTTLS, the connection fails.
- `smtp://host[:port]?starttls=none` for a loopback test server only. Credentials are rejected in this mode.

Keep the URL in environment-backed configuration. Percent-encode reserved characters in credentials. Do not write SMTP credentials into source files or logs.

Supported query options:

| Option | Default | Description |
| --- | --- | --- |
| `timeout_ms` | `10000` | DNS, connect, handshake, and per-I/O timeout; range `1..=300000`. |
| `max_message_bytes` | `10485760` | Maximum encoded message size; range 1024 bytes to 100 MiB. |
| `helo` | `localhost` | EHLO name. |
| `tls_verify` | `full` | `full` verifies the chain and host name; `ca` verifies the chain only. `none` is unavailable. |
| `ca_file` | system roots | Optional PEM trust roots file. |
| `sslpin` | none | Optional SHA-256 certificate or SPKI pin accepted by the TLS verifier. |
| `starttls` | `required` for `smtp://` | Set to `none` only for loopback SMTP without authentication. |

The host and port must be permitted by the network sandbox, for example `--allow-net=smtp.example.com:465`. The check runs before DNS lookup or TCP connection.

## Messages and clients

`Address` has `email: String` and optional `name: String`. `Message` contains `from`, `to`, `cc`, `bcc`, `reply_to`, `subject`, optional `text` and `html`, and optional attachments. `Attachment` contains `filename`, `content_type`, `data: Bytes`, and optional `content_id`.

Named native record constructors allow omitting optional fields (defaulting them to `nil`), while positional constructors take all fields in declaration order.

```conduit
message := mail.Message(
    to: [mail.Address(email: "alice@example.net", name: "Alice")],
    subject: "Welcome",
    text: "Welcome to the service.",
    html: "<p>Welcome to the service.</p>",
)
client.send(message)?
```

Supply at least one `to` recipient and at least one of `text` or `html`. `from` is taken from the message or `default_from`. `bcc` addresses are sent in SMTP `RCPT TO` commands and never appear in message headers. Lists contain individual `Address` values; comma-separated address strings are not accepted.

One client can send multiple messages. Calls on a client are serialized. Use `defer client.close()` for scoped clients, or close a long-lived client in the application's `on stop` hook. `send` is synchronous and occupies the calling VM worker; for slower SMTP servers, queue messages through `spawn` and `cdt.chan`. Server acceptance does not prove delivery to an inbox. A connection is marked closed after an I/O failure or protocol desynchronization. SMTP rejections are reset with `RSET` where possible. The client does not retry an uncertain DATA operation because that could duplicate mail.

The sender emits `Date`, `Message-ID`, and `MIME-Version` headers. Text plus HTML uses `multipart/alternative`; inline attachments with `content_id` are related to the HTML part; ordinary attachments use `multipart/mixed`. BCC is omitted from visible headers. Non-ASCII subjects and display names use RFC 2047, and attachment filenames use RFC 2231 encoding. Text bodies use 7bit when valid and otherwise Base64. SMTPUTF8, binary DATA, 8BITMIME, and quoted-printable are not supported.

Limits: up to 100 recipients, 32 attachments, 5 MiB per attachment, and `max_message_bytes` for the final MIME message. Address/header controls and CR/LF are rejected. Email addresses must be ASCII; internationalized mailbox names are not supported.

## Templates

Templates are strings read by the application, such as via `cdt.fs`; `cdt.mail` does not open files itself.

```conduit
html := mail.render_html("<p>Hello {{name}}</p>", ["name": "Alice"])?
text := mail.render_text("Hello {{name}}", ["name": "Alice"])?
```

Placeholders use <code v-pre>{{name}}</code>, where names match `[A-Za-z_][A-Za-z0-9_]*`. Write <code v-pre>\{{</code> for a literal <code v-pre>{{</code>. Unknown values, malformed names, and unclosed placeholders return `MailError`. Extra map entries are ignored. HTML rendering escapes `&`, `<`, `>`, double quotes, and apostrophes; text rendering inserts values unchanged. HTML escaping does not validate URL schemes in `href` or `src`, so validate URL values in the application.

## Errors

`MailError` exposes `kind`, `message`, `stage`, and `smtp_code` (zero when the server did not return a code). Kinds include `invalid_config`, `invalid_address`, `invalid_message`, `permission_denied`, `dns`, `connect`, `timeout`, `tls`, `auth`, `smtp_rejected`, `recipient_rejected`, `encoding`, `message_too_large`, and `closed`. Error messages do not include the URL, password, AUTH payload, or message body; server text is sanitized and truncated.
