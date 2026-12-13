# Conduit

A statically typed domain-specific programming language for data processing, validation pipelines, and modular services, powered by a register-based bytecode VM. Source files use the `.cdt` extension.

## Overview

Conduit is designed with explicit control flow, strict types, and composable standard libraries—without hidden runtime magic or external dependencies.

- **Zero External Dependencies**: Implemented purely using the Rust standard library (`std`) with no external crates.
- **Register Bytecode VM**: Compiles `.cdt` programs to compact register bytecode (`Op`) with split scalar/object registers, copy-on-write (`Arc`) collections, and fused `|>` pipelines.
- **Static Type System & Interfaces**: Catches type mismatches, unhandled error unions, and non-exhaustive `switch` cases at compile time with multi-error source-snippet diagnostics, scalar and payload `enum`s (tagged unions with named fields and default values), user-defined methods (`impl`), behavioral `interface`s with `<T: Bound1 + Bound2>` generic constraints, expression-oriented `if`/`switch`, `guard x := opt else` and `if x := opt` optional bindings, literal/range (`..`, `..=`) and multi-case `switch` arms, and distinct module-scoped type identities across imports.
- **Generics, CoW `var` Mutations, Closures, `spawn`, `worker` & `defer`**: Supports user-defined generic structs/functions/impls (`struct Box<T>`, `func find<T>`), copy-on-write (`var`) field and index mutations (`p.x = 1`, `xs[0] += 2`, `list.set`), safe indexing on `[T]` (`IndexError`), insertion-ordered `Map<K, V>` (`KeyError`) with map literals (`{ "k": v }`), string interpolation (`"hello {x}"`), anonymous lexical closures, `|>` pipelines, concurrent `spawn` background tasks, declarative `worker` channel pools, and LIFO `defer` cleanup on function exit or `?` error propagation.
- **Packages & TS-Style Modules**: Manages local `path` and `git` dependencies via `conduit.toml` and SHA-256-verified `conduit.lock` (`conduit init`, `new`, `add`, `update`), alongside relative `./mod` imports, `export` privacy, and dead-code tree-shaking.
- **Errors as Values**: Functions return explicit union types (`T | Error`), inspected via exhaustive `switch` or propagated via `?`—zero exceptions.
- **Strict Numbers (`Int` & `Float`)**: 64-bit integers (`Int`) and IEEE 754 floats (`Float`) never mix implicitly; conversions (`.to_float()`, `.floor()`, `.ceil()`, `.round()`, `.to_string()`) are always explicit.
- **Explicit Schema Validation**: Mark validators with `[#validator]`, attach `@rule` / `@module.rule(...)` annotations to fields, and execute recursive checks explicitly via `validation.check()`.
- **Built-in Tooling (`fmt`, `lint`, `test`, `lsp`)**: Ships with an opinionated formatter (`conduit fmt`), a 12-rule static linter (`conduit lint` with `--deny-warnings`, `--json`, `--ignore`, and inline `// lint-ignore:` suppressions), a declarative `test` runner (`conduit test` with `before_each`/`after_each`, `fixture`, table-driven `for` tests, test-only `stub`/`unstub`/`mock_calls`, and `--coverage`), and a Language Server (`conduit lsp`) that publishes live type errors and lint warnings.
- **Standard Library (`cdt.*`)**: Built-in host-native modules for unified app lifecycle (`cdt.app`), HTTP & SSE/streaming (`cdt.http`), gRPC + Protobuf over HTTP/2 (`cdt.grpc`), RFC 6455 WebSockets (`cdt.ws`), SQL databases (`cdt.db`), Redis (`cdt.redis`), SMTP mail (`cdt.mail`), Prometheus metrics (`cdt.metrics`), JWT (`cdt.jwt`), channels (`cdt.chan`), typed Pub/Sub topics (`cdt.topic`), in-memory/WAL cache (`cdt.cache`), mutex/RW/file locks (`cdt.lock`), cron scheduling (`cdt.cron`), Thompson NFA regex (`cdt.regex`), JSON (`cdt.json`), schema validation (`cdt.validation`), time (`cdt.time`), environment config (`cdt.env`), CLI parsing & dispatch (`cdt.cli`), filesystem (`cdt.fs`), paths (`cdt.path`), processes (`cdt.process`), crypto (`cdt.crypto`), URLs (`cdt.url`), CSV (`cdt.csv`), math (`cdt.math`), and logging (`cdt.log`).

## Standard Library

| Module | Purpose | Docs |
| :--- | :--- | :--- |
| `cdt.json` | Strict RFC 8259 typed decoding (`json.decode<T>`), deterministic encoding (`json.encode`), tagged-union `enum` discriminator (`"type"`), and unstructured `json.Value` trees (`json.parse`, `json.stringify`) | [cdt.json](docs/src/library/json.md) |
| `cdt.validation` | Field annotations, custom `[#validator]` functions, built-in `min`/`max`/`min_len`/`max_len`/`range`/`not_empty`/`one_of`/`email`/`url`/`uuid` rules, and recursive `validation.check()` | [cdt.validation](docs/src/library/validation.md) |
| `cdt.time` | System clock (`Timestamp`), ISO-8601 UTC formatting/parsing & calendar accessors, monotonic time (`Instant`), arithmetic (`Duration`), `sleep`, and safe `TimeError` handling | [cdt.time](docs/src/library/time.md) |
| `cdt.env` | Typed environment configuration (`@env`, `env.load<T>()`), `get`/`require`, and raw `args()` | [cdt.env](docs/src/library/env.md) |
| `cdt.cli` | Declarative `cli { ... => handler }` DSL & `@cli.*` annotations, `cli.parse<T>()`, `cli.dispatch<T>()`, and `--help` | [cdt.cli](docs/src/library/cli.md) |
| `cdt.fs` | Basic & buffered streaming file I/O (`read_text`, `write_atomic`, `each_line`, `Reader`, `Writer`) | [cdt.fs](docs/src/library/fs.md) |
| `cdt.path` | Cross-platform path manipulation (`join`, `dirname`, `basename`, `ext`, `stem`, `normalize`) | [cdt.path](docs/src/library/path.md) |
| `cdt.process` | Subprocess execution (`run`, `status`, `pipe`), working directory, `pid`, and `exit` | [cdt.process](docs/src/library/process.md) |
| `cdt.crypto` | SHA-256, HMAC-SHA256, Argon2id password hashing (`hash_password` / `verify_password`), SIMD Base64, Hex, `uuid_v4`, and OS-backed CSPRNG | [cdt.crypto](docs/src/library/crypto.md) |
| `cdt.url` | URL parser (`Url`), RFC 3986 percent-encoding, and query string encoding/decoding | [cdt.url](docs/src/library/url.md) |
| `cdt.csv` | RFC 4180 CSV parser and serializer (`parse`, `parse_records`, `stringify`) | [cdt.csv](docs/src/library/csv.md) |
| `cdt.math` | Floating-point math functions (`sqrt`, `pow`, `sin`, `cos`, `ln`, `floor`, `ceil`, `round`, `hypot`) and constants | [cdt.math](docs/src/library/math.md) |
| `cdt.log` | Leveled `stderr` logger with optional structured JSON lines | [cdt.log](docs/src/library/log.md) |
| `cdt.metrics` | Prometheus text-exposition metrics registry (counters, gauges, labeled series, histograms) | [cdt.metrics](docs/src/library/metrics.md) |
| `cdt.regex` | Linear-time Thompson NFA / PikeVM regular expression matching and replacement | [cdt.regex](docs/src/library/regex.md) |
| `cdt.http` | HTTP/1.1 client with built-in TLS and a reusable `http.Client` connection pool, declarative routing, typed JSON validation, SSE/chunked streaming (`http.sse`, `http.stream`), `on start`/`on stop` lifecycle hooks, and `SIGINT`/`SIGTERM` graceful shutdown | [cdt.http](docs/src/library/http.md) |
| `cdt.grpc` | Zero-dependency server-side gRPC + Protobuf + HTTP/2 (`h2c`) + HPACK with unary/streaming `service` blocks, `@proto.*`, `@grpc.status`, and `conduit proto` | [cdt.grpc](docs/src/library/grpc.md) |
| `cdt.ws` | Zero-dependency RFC 6455 WebSockets (`ws "/path" => handler`, `ws.connect`, plus typed JSON `send_json` / `recv_json<T>` with `@validation.*`) | [cdt.ws](docs/src/library/ws.md) |
| `cdt.db` | Zero-dependency PostgreSQL and MySQL wire-protocol drivers (`connect`, `exec`, `query<T>`, `query_one<T>`, `@db.*` models with `find_by`/`update`/`count`, transactions) and declarative `migration`s | [cdt.db](docs/src/library/db.md) |
| `cdt.cron` | Zero-dependency declarative `schedule` blocks, 5-field UTC cron & interval scheduler (`cron.run<T>`, `cron.start<T>`) | [cdt.cron](docs/src/library/cron.md) |
| `cdt.jwt` | Pure-Rust JWT signing & verification (`HS256`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `ES256`, `ES384`) with `jwt.sign`, `jwt.verify<T>`, and `exp`/`nbf`/`iat` validation | [cdt.jwt](docs/src/library/jwt.md) |
| `cdt.lock` | Process-wide named mutexes, writer-fair RWLocks, and inter-process OS advisory file locks (`lock.with`, `lock.file`) | [cdt.lock](docs/src/library/lock.md) |
| `cdt.chan` | Thread-safe bounded & unbounded typed FIFO channels (`Chan<T>`, `chan.open<T>`, `send`/`try_send`, `recv`/`recv_timeout`, `close`, `for item in ch`) and declarative `worker` pools (`concurrency`, `retry`, `backoff`) | [cdt.chan](docs/src/library/chan.md) |
| `cdt.topic` | Typed in-process Pub/Sub hub (`Topic<T>`, `topic.open<T>`, `publish`, `subscribe`, direct WS `join`/`leave`) bridging WebSockets, SSE, HTTP workers, and channels with slow-consumer eviction | [cdt.topic](docs/src/library/topic.md) |
| `cdt.cache` | Thread-safe TTL + LRU in-memory stores, stampede-safe `get_or_set`, atomic `incr`, snapshots, and append-only WAL persistence | [cdt.cache](docs/src/library/cache.md) |
| `cdt.redis` | Zero-dependency RESP2 TCP client (KV, JSON, Hash, List, Set, raw `cmd`) and Lua-verified distributed locks (`with_lock`) | [cdt.redis](docs/src/library/redis.md) |
| `cdt.mail` | SMTP with verified TLS, reusable clients, typed messages, MIME attachments, and escaped templates | [cdt.mail](docs/src/library/mail.md) |
| `cdt.app` | Unified declarative `app` coordinator (`config`, `http`, `schedule`, `shutdown`, `on start`/`on stop`, `app.run<T>`, `app.start<T>`) | [cdt.app](docs/src/library/app.md) |

## Installation

Rust and Cargo are **not required** to use Conduit.

### macOS & Linux
```bash
curl -fsSL https://raw.githubusercontent.com/resoul/conduit/main/install.sh | sh
```

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/resoul/conduit/main/install.ps1 | iex
```

## Usage

```bash
# Type-check a Conduit file
conduit check main.cdt

# Run the built-in linter (add --deny-warnings for CI)
conduit lint
conduit lint --deny-warnings

# Format Conduit source files
conduit fmt main.cdt

# Run a Conduit program
conduit run main.cdt

# Run built-in tests in .cdt files
conduit test

# Inspect HTTP router table or export OpenAPI 3.0.3 JSON spec
conduit routes main.cdt
conduit openapi main.cdt -o openapi.json

# Watch and auto-reload on .cdt changes
conduit watch main.cdt

# Start the stdio Language Server (for IDEs)
conduit lsp

# Build a standalone executable with embedded bytecode
conduit build main.cdt -o app

# Disassemble compiled VM bytecode
conduit disasm main.cdt

# Run built-in VM performance benchmarks
conduit bench --strict

# Manage database migrations (status, migrate, rollback)
conduit db status main.cdt --url postgres://conduit:secret@127.0.0.1:5432/app
```

### Permissions & Sandbox

For local convenience, bare `conduit run main.cdt` (and `watch`, `test`, `cron run`) allows all host capabilities by default. **When running scripts from untrusted sources, enable the capability sandbox with `--sandbox`** (or pass scoped `--allow-*` flags, which automatically deny everything not explicitly granted):

```bash
# Deny all host access (filesystem, network, subprocesses, environment)
conduit run --sandbox main.cdt

# Allow only HTTP client/server on loopback and reading ./public
conduit run --allow-net=127.0.0.1:8080 --allow-read=./public server.cdt

# Allow everything except specific sensitive env vars or metadata hosts
conduit run --allow-all --deny-env=AWS_SECRET_ACCESS_KEY --deny-net=169.254.169.254 app.cdt
```

Supported capability flags: `--sandbox` (`--deny-all`, `--no-permissions`), `--allow-all` (`-A`), and scoped `--allow-read[=paths]`, `--deny-read[=paths]`, `--allow-write[=paths]`, `--deny-write[=paths]`, `--allow-net[=hosts]`, `--deny-net[=hosts]`, `--allow-run[=cmds]`, `--deny-run[=cmds]`, `--allow-env[=vars]`, `--deny-env[=vars]`. Explicit `--deny-*` rules always override `--allow-*`.

## Documentation

For syntax guides, language rules, and standard library references, see the documentation:

- **Online Documentation:** [https://resoul.github.io/conduit/](https://resoul.github.io/conduit/)
- **Documentation Sources:** [docs/src/introduction.md](docs/src/introduction.md)
  - [Types & Records (`Float`, Generics, Optionals)](docs/src/language/types.md)
  - [Control Flow (`guard`, `if`/`switch` Expressions, Ranges)](docs/src/language/control-flow.md)
  - [Functions, Closures & Generics](docs/src/language/functions.md)
  - [Collections (`[T]` & `Map<K, V>`)](docs/src/language/collections.md)
  - [Errors & Unions](docs/src/language/errors.md)
  - [Modules & Privacy](docs/src/language/modules.md)
  - [CLI Reference (`check`, `lint`, `fmt`, `test`, `build`)](docs/src/getting-started/cli.md)

### Run the Documentation Locally

Requires Node.js 20 or newer. From the repository root, install dependencies and start the live preview:

```bash
npm ci
npm run docs:dev
```

VitePress prints the local URL; it is usually `http://localhost:5173/conduit/`. To build and preview the production version:

```bash
npm run docs:build
npm run docs:preview
```

## Editor Support

Conduit provides a TextMate syntax grammar (`editors/textmate`) with the bundled **Conduit PhpStorm Dark** theme and a built-in Language Server (`conduit lsp`) for JetBrains (PhpStorm, RustRover + LSP4IJ), Antigravity, and VS Code. See [editors/README.md](editors/README.md) for setup instructions.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and version history.
