# `cdt.grpc`

Zero-dependency server-side **gRPC + Protobuf + HTTP/2 (`h2c`) + HPACK** built directly on Rust `std`.

Define services declaratively with `service`, `rpc`, `stream T`, and explicit `@proto.tag(n)` wire numbers—no `.proto` codegen step required, while `conduit proto` exports `.proto` files for external clients (`grpcurl`, Go, Rust, Python, browser proxies).

```conduit
import * as app from "cdt.app"
import * as chan from "cdt.chan"
import * as grpc from "cdt.grpc"
import * as validation from "cdt.validation"

enum Status {
    @proto.tag(0) Active
    @proto.tag(1) Archived
}

@grpc.status("NOT_FOUND")
error UserNotFound {
    message: String
}

struct GetUserReq {
    @proto.tag(1) @validation.min_len(1) id: String
}

struct User {
    @proto.tag(1) id: String
    @proto.tag(2) name: String
    @proto.tag(3) status: Status
}

@proto.package("users.v1")
service Users {
    rpc GetUser(req: GetUserReq, ctx: grpc.Context) -> User | UserNotFound {
        if req.id == "missing" {
            return UserNotFound(message: "user {req.id} not found")
        }
        trace := ctx.metadata("x-trace-id") ?? "none"
        return User(id: req.id, name: "Alice ({trace})", status: Status.Active)
    }

    rpc WatchEvents(req: GetUserReq) -> stream User {
        ch := chan.open<User>(4)
        spawn {
            ch.send(User(id: req.id, name: "created", status: Status.Active))
            ch.close()
        }
        return ch
    }
}

app Api {
    grpc Users on "0.0.0.0:50051"
    shutdown 5s
}

export func main() -> Void | app.AppError {
    app.run<Api>()?
}
```

## Service & RPC Declarations

* `[export] service Name { rpc Method(...) -> Ret ... }`
* `service` blocks accept optional `@proto.package("my.pkg.v1")` (defaults to lowercase service name).
* Inside `service`, `rpc` methods can use any of the four streaming modes:
  * **Unary**: `rpc Foo(req: Req[, ctx: grpc.Context]) -> Resp [| Err...]`
  * **Server-streaming**: `rpc Foo(req: Req[, ctx: grpc.Context]) -> stream Resp [| Err...]`
  * **Client-streaming**: `rpc Foo(reqs: stream Req[, ctx: grpc.Context]) -> Resp [| Err...]`
  * **Bidirectional**: `rpc Foo(reqs: stream Req[, ctx: grpc.Context]) -> stream Resp [| Err...]`
* `Void` (`rpc Ping() -> Void`) maps to `google.protobuf.Empty`. Primitive scalars (`Int`, `Float`, `Bool`, `String`, `Bytes`), lists, maps, and enums at top-level RPC endpoints wrap into synthetic protobuf messages automatically.
* `stream T` in parameters or return types desugars to `Chan<T>` inside the RPC body (`for item in reqs { ... }`, `ch.send(v)`, `ch.fail(err)`).
* `ctx: grpc.Context` (if present) must be the **last** parameter.
* In `test` blocks, call RPC handlers directly via `ServiceName.MethodName(...)`.

## Protobuf & gRPC Annotations

| Annotation | Target | Purpose |
| :--- | :--- | :--- |
| `@proto.package("pkg.v1")` | `service` | Sets proto3 package name and HTTP/2 `:path` prefix (`/<pkg>.<Svc>/<Method>`). |
| `@proto.tag(n)` | `struct` field, `enum` variant, variant field | Required explicit protobuf field/enum number (`1..=536870911`, excluding `19000..=19999`; unit enums must define `0`). |
| `@proto.reserved(1, 5..7, "old")` | `struct`, `enum`, data `enum` | Marks tag numbers, inclusive ranges, and field names reserved against accidental reuse. |
| `@grpc.status("NOT_FOUND")` | `error` struct | Maps returned/failed Conduit error values to one of the 17 canonical gRPC status codes. |

## `grpc.Context` Methods

| Method | Signature | Description |
| :--- | :--- | :--- |
| `metadata` | `(name: String) -> String?` | Case-insensitive lookup of incoming ASCII request metadata (`-bin` headers are omitted). |
| `deadline_ms` | `() -> Int?` | Remaining milliseconds derived from `grpc-timeout`, or `nil` if absent. |
| `cancelled` | `() -> Bool` | `true` when the client sent `RST_STREAM`, dropped the connection, `grpc-timeout` elapsed, or the app is shutting down. |
| `peer` | `() -> String` | Remote client address string. |

## Shared HTTP/1.1 + gRPC Port vs. gRPC-Only Port

* **Shared port**: `app MyApp { http ApiRouter on "0.0.0.0:8080"; grpc ServiceA; grpc ServiceB }` serves HTTP/1.1, SSE, WebSockets, and `h2c` prior-knowledge gRPC on the **same TCP port** via 24-byte HTTP/2 connection preface inspection.
* **gRPC-only port**: `app MyApp { grpc ServiceA on "0.0.0.0:50051" }` serves `h2c` gRPC only and rejects plain HTTP/1.1 requests with `404 Not Found`.
* Conduit implements cleartext `h2c` prior knowledge. Terminate TLS at a reverse proxy (`nginx`, `Envoy`, `Caddy`) in front of production services, or use `grpcurl -plaintext`.

## Exporting `.proto` and Inspecting Routes

```bash
# Print deterministic proto3 definitions for all services
conduit proto service.cdt

# Write a single-package schema to disk for external gRPC clients / protoc
conduit proto service.cdt -o service.proto

# Write one .proto file per package (required when a file defines multiple packages)
conduit proto service.cdt --out-dir ./proto

# List HTTP routes alongside RPC endpoints
conduit routes service.cdt
```

## Streaming Errors, Validation & Limits

* Calling `ch.fail(err)` on a response `Chan<T>` closes the stream and delivers the mapped `grpc-status` and bounded percent-encoded `grpc-message` in trailing `HEADERS`.
* `@validation.*` rules on incoming decoded request structs are checked automatically and map to `INVALID_ARGUMENT`.
* Compressed gRPC frames (`grpc-encoding` other than `identity` or compressed payload flag `1`) return `UNIMPLEMENTED`.
* Default inbound message limit is **4 MiB** (`RESOURCE_EXHAUSTED`), default `MAX_CONCURRENT_STREAMS` per HTTP/2 connection is **64**, and runtime worker/concurrency caps can be tuned with `CONDUIT_GRPC_WORKERS`, `CONDUIT_GRPC_MAX_CONNS`, `CONDUIT_GRPC_MAX_CONCURRENT_RPCS`, and `CONDUIT_GRPC_MAX_CONNS_PER_IP`.
* In RPC handlers, blocking channel operations (`send`, `recv`, and `recv_timeout`) check cancellation and the RPC deadline at intervals of up to 20 ms. A shorter channel receive timeout still returns `nil`.
* On shutdown, gRPC gives active connections the configured grace period and allows up to 200 ms more for worker cleanup. If workers remain active, Conduit logs a warning and adds their count to `conduit_grpc_shutdown_workers_unfinished_total`. Those threads may continue running until their blocking operations return.
