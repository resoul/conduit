# Migrating from `0.3.x` to `0.4.0`

Conduit `0.4.0` introduces real-time WebSockets (`cdt.ws`), Server-Sent Events (`http.sse`), chunked HTTP streaming (`http.stream`), and two planned security breaking changes originally announced in `0.3.5`.

---

## 1. Non-Loopback Database Connections Default to Verified TLS

In `0.3.x`, omitted `sslmode` / `ssl-mode` query parameters in `db.connect` and `db.pool` defaulted to plaintext (`disable` / `disabled`) even for remote hosts, while emitting a warning.

Starting in **`0.4.0`**:
- **Loopback hosts** (`localhost`, `127.0.0.1`, `::1`) continue to default to plaintext (`sslmode=disable` / `ssl-mode=disabled`).
- **Non-loopback hosts** (cloud databases, RFC 1918 IPs, Docker hostnames like `db`) now default to verified TLS with hostname verification:
  - PostgreSQL: `sslmode=verify-full`
  - MySQL: `ssl-mode=verify_identity`

### How to migrate

- **Production / TLS with public CA:** No change required if your database presents a valid certificate matching its hostname.
- **Internal or self-signed CA:** Provide your CA bundle (`sslrootcert`) and optionally `verify-ca` if the certificate lacks hostname SANs:
  ```text
  postgres://user:pass@db.internal:5432/app?sslmode=verify-ca&sslrootcert=/etc/ssl/db-ca.pem
  mysql://user:pass@db.internal:3306/app?ssl-mode=verify_ca&sslrootcert=/etc/ssl/db-ca.pem
  ```
- **Trusted private/Docker network without TLS (explicit opt-out):**
  ```text
  postgres://user:pass@db:5432/app?sslmode=disable
  mysql://user:pass@db:3306/app?ssl-mode=disabled
  ```

---

## 2. `crypto.verify_password` Now Returns `Bool | CryptoError`

Previously, `crypto.verify_password(password, encoded)` returned `Bool`, forcing password-gate saturation to surface only as a generic runtime error (`503` at the HTTP layer).

In **`0.4.0`**, the signature matches `crypto.hash_password`:

```conduit
func crypto.verify_password(password: String, encoded: String) -> Bool | crypto.CryptoError
```

### How to migrate

If your enclosing function already returns an error union including `crypto.CryptoError`, append `?`:

```conduit
// 0.3.x
ok := crypto.verify_password(password, stored_hash)

// 0.4.0
ok := crypto.verify_password(password, stored_hash)?
```

Inside HTTP route handlers returning `http.Response`, handle the union explicitly with `switch` (preserving graceful `503 Service Unavailable` shedding when the Argon2id gate is saturated):

```conduit
var password_ok = false
switch crypto.verify_password(body.password, stored_hash) {
    case Bool(ok):
        password_ok = ok
    case crypto.CryptoError(e):
        if e.kind == "overloaded" {
            hdrs := Map.from([("retry-after", "1")])
            return http.response_with(503, e.message, hdrs)
        }
        return http.response(500, e.message)
}
```

---

## 3. New Capabilities in `0.4.0`

- **Server-Sent Events & Chunked Streaming:** See [`cdt.http`](../library/http.md) (`http.SseEvent`, `http.sse(ch, keep_alive_ms?)`, `http.stream(ch, content_type?)`).
- **WebSockets (`cdt.ws`):** See [`cdt.ws`](../library/ws.md) for declarative `ws "/path" => handler` routes, `Router.{ws, ws_limits, ws_protocols}`, and `ws.connect("wss://...")`.
- **Full Runnable Example:** Check out `examples/realtime_chat/` (`conduit check examples/realtime_chat/main.cdt`, `conduit routes examples/realtime_chat/main.cdt`).
