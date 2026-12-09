# `cdt.topic`

Typed in-process Pub/Sub hub (`Topic<T>`) for zero-blocking fan-out between WebSockets (`cdt.ws`), SSE (`http.sse`), streaming responses (`http.stream`), HTTP handlers, and `cdt.chan` workers.

```conduit
import * as http from "cdt.http"
import * as ws from "cdt.ws"
import * as topic from "cdt.topic"

struct ChatEvent {
    room: String
    sender: String
    body: String
}

func ws_room(conn: ws.WsConn, req: http.Request) -> Void {
    room := req.param("room") ?? "general"
    t := topic.open<ChatEvent>("room:{room}")
    t.join(conn)

    while true {
        switch conn.recv() {
            case ws.WsMessage(m):
                if m.is_text() {
                    _n := t.publish(ChatEvent(room: room, sender: "ws", body: m.text))
                }
            case Nil:
                return
            case ws.WsError(_e):
                return
        }
    }
}

router ChatRouter {
    ws "/ws/:room" => ws_room

    get "/events/:room" => func(req: http.Request) -> http.Response {
        room := req.param("room") ?? "general"
        sse_t := topic.open<http.SseEvent>("sse:{room}")
        return http.sse(sse_t.subscribe(64))
    }

    post "/broadcast/:room" => func(req: http.Request) -> http.Response {
        room := req.param("room") ?? "general"
        ws_sent := topic.open<ChatEvent>("room:{room}").publish(
            ChatEvent(room: room, sender: "http", body: req.body),
        )
        sse_sent := topic.open<http.SseEvent>("sse:{room}").publish(
            http.SseEvent(event: "message", id: nil, data: req.body, retry: nil),
        )
        return http.text("{ws_sent}:{sse_sent}")
    }
}
```

## Types & Error Modeling

* `Topic<T>` — Generational handle to a named process-wide topic (`Topic<T>` can be passed across functions, captured by closures/`spawn`, and compared cleanly against type mismatches).
* `TopicError { kind: String, message: String }`:
  * `"invalid_name"` — `name` is empty (`""`).
  * `"type_mismatch"` — An active topic with `name` already exists for a different element type `U != T`.

## Module Functions

| Function | Signature | Description |
| :--- | :--- | :--- |
| `open` | `topic.open<T>(name: String) -> Topic<T>` | Opens an existing topic or creates a new one bound to type `T`. Fails with a runtime error on empty names or element type mismatches. |
| `try_open` | `topic.try_open<T>(name: String) -> Topic<T> \| TopicError` | Non-throwing variant returning `TopicError` (`"invalid_name"` or `"type_mismatch"`) on failure. |
| `drop` | `topic.drop(name: String) -> Bool` | Removes `name` from the topic registry, closes all subscribed `Chan<T>` channels, invalidates existing handles (`publish`/`subscribe` become no-ops), and allows reopening the name with another type. |

## `Topic<T>` Methods

| Method | Signature | Description |
| :--- | :--- | :--- |
| `publish` | `t.publish(val: T) -> Int` | Non-blocking broadcast to every active `Chan<T>` and `WsConn` subscriber. Returns the number of recipients delivered to. |
| `subscribe` | `t.subscribe(capacity?: Int) -> Chan<T>` | Creates a bounded `Chan<T>` subscriber (default capacity `64`) suitable for `http.sse(...)`, `http.stream(...)`, `worker`, or `for x in ch`. |
| `join` | `t.join(conn: ws.WsConn) -> Void` | Subscribes a server `ws.WsConn` directly via its reactor outbound queue—no extra forwarder thread needed. Duplicate joins on the same `WsConn` are ignored. |
| `leave` | `t.leave(conn: ws.WsConn) -> Bool` | Detaches a `ws.WsConn` from the topic without closing the WebSocket connection; returns `true` if it was subscribed. |
| `subscribers` | `t.subscribers() -> Int` | Prunes closed subscribers and returns the active `Chan<T>` + `WsConn` subscriber count. |
| `name` | `t.name() -> String` | Returns the topic name (or `""` if the handle was dropped). |

## WebSocket Serialization Rules

When `t.publish(val)` delivers to one or more `join`ed server WebSocket connections (`WsConn`), the outbound frame is encoded lazily **at most once** per broadcast:

* `String` → RFC 6455 **Text** frame with the raw UTF-8 string bytes (no extra JSON quotes).
* `Bytes` → RFC 6455 **Binary** frame with the raw bytes.
* `http.SseEvent` → RFC 6455 **Text** frame containing the `data` field.
* Structs, tagged-union `enum`s, `Map`, lists, and scalars → deterministic JSON serialized with `json.encode` semantics in a **Text** frame.

## Slow-Consumer & Disconnect Protection

`t.publish(val)` never blocks the caller or healthy subscribers when a consumer stalls or disconnects:

* **`Chan<T>` subscribers:** Uses non-blocking `try_send`. If a channel is closed or its bounded queue is full, that subscriber is immediately detached from the topic and closed cleanly so its downstream consumer (e.g., an SSE connection) drains remaining items and exits instead of leaking memory.
* **`WsConn` subscribers:** Closed connections or saturated outbound frame queues (`MAX_WS_OUTBOUND_FRAMES` / `MAX_WS_OUTBOUND_BYTES`) are pruned immediately from the topic during `publish` or `subscribers()`.
