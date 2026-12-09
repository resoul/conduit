# `realtime_chat` Example

Real-time WebSocket, typed Pub/Sub (`cdt.topic`), Server-Sent Events (`http.sse`), and chunked streaming (`http.stream`) example built with Conduit `0.4.5`.

## Highlights

- **Typed WebSocket JSON Protocol (`cdt.ws` + `@validation.*`)**: Uses `ClientMsg` (`Say`, `Rename`, `Ping`) and `ServerMsg` (`Joined`, `Message`, `Notice`, `Pong`, `Error`) data `enum`s with `conn.recv_json<ClientMsg>()` and `conn.send_json(ServerMsg...)`, returning non-fatal `ServerMsg.Error` replies on `"decode_error"`, `"validation_failed"`, and `"protocol_error"`.
- **In-Process Room Fan-Out (`cdt.topic`)**: `topic.open<ServerMsg>("chat:ws:{room}")` delivers directly to `t.join(conn)` WebSocket queues without per-client forwarder threads, while `topic.open<http.SseEvent>("chat:sse:{room}")` feeds `/events/:room` via `http.sse(sse_t.subscribe(64))` and `POST /rooms/:room/broadcast`.
- **Cancelable Heartbeat (`CancelToken`)**: `spawn` + `time.sleep(15000)` wakes immediately when a client disconnects or the server stops.

## Commands

Type-check, lint, and inspect routes:

```bash
conduit check examples/realtime_chat/main.cdt
conduit lint examples/realtime_chat --deny-warnings
conduit routes examples/realtime_chat/main.cdt
```

Run the live server:

```bash
conduit run examples/realtime_chat/main.cdt
```

Or inside the capability sandbox:

```bash
conduit run --sandbox --allow-net=127.0.0.1:8080 examples/realtime_chat/main.cdt
```

Broadcast a message over HTTP to both WebSocket and SSE room subscribers:

```bash
curl -X POST http://127.0.0.1:8080/rooms/general/broadcast \
  -H 'Content-Type: application/json' \
  -d '{"text":"Hello room!","sender":"admin"}'
```
