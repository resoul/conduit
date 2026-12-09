# `cdt.ws`

Zero-dependency RFC 6455 WebSocket client and server upgrade support integrated with the non-blocking HTTP reactor, declarative `router` DSL, built-in `native::tls` (`wss://`), and capability sandbox.

```conduit
import * as http from "cdt.http"
import * as ws from "cdt.ws"

func on_chat(conn: ws.WsConn, req: http.Request) -> Void {
    room := req.param("room") ?? "general"
    _ok := conn.send_text("joined:{room}")
    while true {
        switch conn.recv() {
            case ws.WsMessage(m):
                if m.is_text() {
                    _s := conn.send_text(m.text)
                } else {
                    _s := conn.send_bytes(m.data)
                }
            case Nil:
                return
            case ws.WsError(_e):
                return
        }
    }
}

router ChatApi {
    cors "*"
    ws "/chat/:room" => on_chat
}
```

## Types

* `WsConn` — Thread-safe full-duplex RFC 6455 connection handle shared across server upgrade handlers and `ws.connect(...)` clients.
* `WsMessage { kind: String, text: String, data: Bytes }` (`kind` is `"text"` or `"binary"`).
  * `.is_text() -> Bool`
  * `.is_binary() -> Bool`
* `WsError { kind: String, message: String }` — Error kinds include `"invalid_url"`, `"blocked_addr"`, `"dns_error"`, `"connect_error"`, `"tls_error"`, `"handshake_error"`, `"protocol_error"`, `"io_error"`, `"closed"`, `"crypto_error"`, `"encode_error"`, `"decode_error"`, `"validation_failed"`.

## Module Functions

| Function | Signature | Description |
| :--- | :--- | :--- |
| `connect` | `ws.connect(url: String, headers?: Map<String, String>, deny_private?: Bool) -> WsConn \| WsError` | Connects to a `ws://` or `wss://` endpoint over the zero-dependency TCP/TLS stack (`Permissions::check_net` enforced; `deny_private = true` blocks loopback, RFC 1918, CGNAT, and link-local/metadata hosts with `"blocked_addr"`). |

## `WsConn` Methods

| Method | Signature | Description |
| :--- | :--- | :--- |
| `send_text` | `conn.send_text(text: String) -> Void \| WsError` | Sends a UTF-8 text frame (automatically client-masked on `ws.connect` connections). |
| `send_bytes` | `conn.send_bytes(data: Bytes) -> Void \| WsError` | Sends a binary frame. |
| `send_json` | `conn.send_json<T>(val: T) -> Void \| WsError` | Serializes `val` (structs, data `enum`s, maps, lists, scalars) with `json.encode` semantics and sends a UTF-8 text frame (`WsError { kind: "encode_error" }` on failure). |
| `recv` | `conn.recv() -> WsMessage \| Nil \| WsError` | Blocks until the next message (`WsMessage`), clean EOF (`Nil`), or protocol/I/O error (`WsError`). Control Ping/Pong and Close handshakes are handled transparently. |
| `recv_timeout` | `conn.recv_timeout(timeout_ms: Int) -> WsMessage \| Nil \| WsError` | Same as `recv()`, returning `Nil` when no frame arrives within `timeout_ms`. |
| `recv_json` | `conn.recv_json<T>() -> T \| Nil \| WsError` | Receives the next text frame, decodes it as `T`, and runs `@validation.*` checks without closing the socket on `"decode_error"`, `"validation_failed"`, or binary `"protocol_error"`. |
| `recv_json_timeout` | `conn.recv_json_timeout<T>(timeout_ms: Int) -> T \| Nil \| WsError` | Timed variant of `recv_json<T>()`, returning `Nil` on timeout or clean EOF. |
| `ping` | `conn.ping(payload?: Bytes) -> Void \| WsError` | Sends a Ping control frame (up to 125 payload bytes). |
| `close` | `conn.close(code?: Int, reason?: String) -> Void \| WsError` | Initiates an RFC 6455 Close handshake (defaults to code `1000`, UTF-8 reason <= 123 bytes). |
| `is_closed` | `conn.is_closed() -> Bool` | Returns `true` once the connection or peer has closed. |
| `path` | `conn.path() -> String` | Returns the request path associated with the WebSocket session. |
| `protocol` | `conn.protocol() -> String?` | Returns the negotiated `Sec-WebSocket-Protocol` subprotocol, if any. |
| `set_limits` | `conn.set_limits(max_frame_bytes: Int, max_message_bytes: Int) -> Void` | Overrides incoming frame/message size caps on an open `WsConn` (clamped to protocol bounds). |

## Server Upgrade, Reactor Architecture & Security

* **Declarative & imperative routes:** Declare `ws "/path" => handler` (inside `router`, `group`, or `guard` blocks) or call `r.ws(pattern, handler)` on `http.Router`.
* **Handler signatures:**
  * Unguarded: `(ws.WsConn) -> Void` or `(ws.WsConn, http.Request) -> Void`.
  * Guarded (`guard auth { ws "/room" => handler }`): `(ws.WsConn, http.Request, Ctx) -> Void`.
* **Handshake validation (`101` / `401` / `403` / `426`):** Validates `GET`, `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Version: 13`, and 16-byte `Sec-WebSocket-Key` (`426 Upgrade Required` if missing Upgrade; `403 Forbidden` when `Origin` violates configured `cors`; `401`/custom `Response` if a `guard` rejects). Selected subprotocols can be restricted with `r.ws_protocols(["chat.v1", ...])`.
* **Non-blocking reactor execution:** On `kqueue`/`epoll` targets, upgraded sockets enter `ConnPhase::WebSocket` inside `http_reactor` with bounded inbound/outbound frame queues, heartbeat Ping/Pong, write deadlines, and idle socket management outside the VM HTTP worker pool.
* **Protocol safety:** Server endpoints require client frames to be masked (closing with `1002` if unmasked), validate UTF-8 strictly on Text/Close frames (`1007`), enforce per-frame (`1 MiB` default) and reassembled message (`4 MiB` default, configurable via `r.ws_limits(...)` or `conn.set_limits(...)`) limits (`1009`), and reassemble fragmented Continuation streams while allowing interleaved control frames.
* **Structured cancellation (`CancelToken`):** Each upgraded server WebSocket session runs under a per-connection `CancelToken` (linked as a child of the router/app server token), automatically inherited by child `spawn` tasks. Calling `conn.close()`, peer disconnection, or server shutdown (`r.stop()`, `app.stop()`, `SIGINT`/`SIGTERM`) immediately cancels that subtree and wakes any blocked `time.sleep(...)` inside the connection handler or its `spawn` background tasks.
* **Pub/Sub fan-out (`cdt.topic`):** Use `topic.open<T>(name).join(conn)` (see [`cdt.topic`](topic.md)) to broadcast messages directly to server `WsConn` outbound queues without spawning per-connection forwarder threads.
* **Client `ws://` / `wss://` & Sandbox:** `ws.connect` enforces `--allow-net` / `Permissions::check_net`, verifies certificates with `VerifyFull` on `wss://` (CRL and OCSP revocation checks are out of scope), and supports optional `deny_private = true` SSRF filtering across resolved IPs.

## Typed JSON & Validation (`send_json` / `recv_json`)

Combine data `enum`s and `@validation.*` rules directly over WebSockets without closing the socket on malformed client payloads:

```conduit
import * as ws from "cdt.ws"
import * as validation from "cdt.validation"

enum ClientMsg {
    Say(text: String @validation.not_empty @validation.max_len(200)),
    Ping,
}

enum ServerMsg {
    Reply(text: String),
    Pong,
    Error(kind: String, message: String),
}

func handle_rpc(conn: ws.WsConn) -> Void {
    while true {
        switch conn.recv_json<ClientMsg>() {
            case ClientMsg(msg):
                switch msg {
                    case ClientMsg.Say(txt):
                        _s := conn.send_json(ServerMsg.Reply(text: txt))
                    case ClientMsg.Ping:
                        _s := conn.send_json(ServerMsg.Pong)
                }
            case Nil:
                return
            case ws.WsError(e):
                if e.kind == "decode_error" || e.kind == "validation_failed" || e.kind == "protocol_error" {
                    _s := conn.send_json(ServerMsg.Error(kind: e.kind, message: e.message))
                } else {
                    return
                }
        }
    }
}
```
