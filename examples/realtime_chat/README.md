# `realtime_chat` Example

Real-time WebSocket, Server-Sent Events (`http.sse`), and chunked streaming (`http.stream`) example built with Conduit `0.4.3`.

## Files

- `main.cdt` — Declarative `ChatApi` router (`cors`, `metrics`, `request_id`, `group "/ws" { ws "/chat/:room" => ws_chat }` with a cancelable `spawn` + `time.sleep` heartbeat ping, `/events` SSE feed, `/export` chunked stream) configured with `.ws_protocols(["chat.v1"])` and `.ws_limits(65536, 262144)`

## Commands

Type-check and inspect routes:

```bash
conduit check examples/realtime_chat/main.cdt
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
