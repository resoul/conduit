# Command Line Interface

The `conduit` CLI provides tools for checking, compiling, executing, disassembling, and benchmarking Conduit programs.

---

## Command Reference

| Command | Arguments | Description |
| :--- | :--- | :--- |
| `conduit init` | `[dir] [--name <pkg>]` | Initializes `conduit.toml`, `conduit.lock`, and an entry stub in an existing directory. |
| `conduit new` | `<name>` | Scaffolds a new package directory (`conduit.toml`, `src/main.cdt`, `tests/main_test.cdt`). |
| `conduit add` | `<pkg> <--path <dir> \| --git <url> [--rev <r> \| --tag <t>]>` | Adds a package dependency to `conduit.toml` and locks its SHA-256 checksum in `conduit.lock`. |
| `conduit update` | None | Re-resolves dependencies and updates `conduit.lock`. |
| `conduit build` | `<file.cdt> [-o <output>]` | Compiles and bundles the program (including relative imports) into a standalone executable. |
| `conduit run` | `[perm-flags...] <file.cdt\|file.cdtb> [-- args...]` | Type-checks, compiles to bytecode (or runs a bundle), and executes `main()` in the VM. |
| `conduit test` | `[file_or_dir] [perm-flags...] [--filter <pat>] [--fail-fast] [--coverage]` | Discovers and runs `test` blocks (including hooks, fixtures, table tests, mocks, and `--coverage`). |
| `conduit watch` | `[perm-flags...] <file.cdt> [args...]` | Watches `.cdt` files and automatically recompiles and restarts on changes. |
| `conduit lsp` | None | Starts the stdio Language Server (diagnostics, hover, definition, symbols, rename, formatting, completion) for IDEs. |
| `conduit fmt` | `<file_or_dir> [--check]` | Formats `.cdt` source files (or checks formatting with `--check`). |
| `conduit lint` | `[file_or_dir] [--deny-warnings] [--json] [--ignore <rules>]` | Runs static & typed lint rules on `.cdt` files. |
| `conduit routes` | `<file.cdt> [--router <name>]` | Prints the declarative HTTP router route table (`METHOD`, `PATH`, `HANDLER`, `BODY`, middleware). |
| `conduit openapi` | `<file.cdt> [--router <name>] [--title <str>] [--version <str>] [--server <url>] [-o <file>]` | Generates an OpenAPI 3.0.3 JSON specification from declarative `router` and `@validation.*` schemas. |
| `conduit env example` | `<file.cdt> [-o <file>]` | Generates a `.env.example` template from `config` and `@env` fields. |
| `conduit proto` | `<file.cdt> [-o <file> \| --out-dir <dir>]` | Exports deterministic proto3 definitions (`--out-dir` writes one file per package, e.g. `alpha.v1` becomes `alpha_v1.proto`). |
| `conduit check` | `<file.cdt>` | Performs static semantic analysis and type checking without running code. |
| `conduit disasm` | `<file.cdt>` | Compiles the program and prints the disassembled register bytecode. |
| `conduit bench` | `[--filter <pat>] [--strict] [--op-pairs]` | Runs the built-in VM benchmark suite and checks target performance gates. |
| `conduit --version` (`-V`) | None | Prints the installed Conduit version. |
| `conduit --help` (`-h`) | None | Displays the usage instructions. |

---

## Examples of Usage

### Checking a Project

```bash
conduit check main.cdt
```

If checks pass, Conduit prints a summary of compiled types and functions (`OK: N type(s), M function(s)`). If errors exist across functions or imported files, Conduit displays snippet-based caret diagnostics pointing to each file, line, and column:

```text
error[2:10]: Operator '+' cannot be applied to String and Int
 --> main.cdt:2:10
   |
 2 |     x := "hello" + 1
   |          ^
```

### Disassembling Bytecode

To inspect the register bytecode emitted for a program:

```bash
conduit disasm main.cdt
```

### Running Benchmarks

```bash
conduit bench --strict
conduit bench --strict --filter collections.map_records
conduit bench --filter compute --op-pairs
conduit bench --filter grpc
conduit bench --filter spawn
```

Use a release build for benchmark timings. The suite reports the median and median absolute deviation in microseconds per operation. `--filter` selects workloads by name substring, `--strict` exits with status 1 if a selected workload exceeds its target, and `--op-pairs` collects an un-timed profiling pass reporting the top 20 VM opcode transition pairs. For `collections.map_records`, one operation maps 4,096 records and the target is 140 µs.

The `grpc` and `spawn` filters report throughput and p50, p95 and p99 latency. The `grpc` benchmark opens local HTTP/1.1 and HTTP/2 connections and validates response status, content and stream completeness. A failed operation stops the benchmark even in a release build.

### Building a Standalone Executable

```bash
conduit build main.cdt -o my_app
./my_app
```

Resolves all relative module imports, performs tree-shaking and type-checking ahead of time, and emits a self-contained executable with SHA-256-verified embedded bytecode (`CDTB0002`). Runtime arguments passed to `./my_app` are forwarded directly to `env.args()` and `cdt.cli`.

### Watching & Auto-Reloading in Development

```bash
conduit watch main.cdt
```

Polls `.cdt` files in the project directory and automatically stops, recompiles, and restarts `conduit run` whenever any file changes.

### Managing Database Migrations (`conduit db`)

```bash
conduit db status main.cdt --url postgres://conduit:secret@127.0.0.1:5432/app
conduit db migrate main.cdt --url postgres://conduit:secret@127.0.0.1:5432/app [--dry-run]
conduit db rollback main.cdt --url postgres://conduit:secret@127.0.0.1:5432/app [--steps 1] [--dry-run]
```

Inspects, applies, or rolls back declarative `migration <version> "<name>"` blocks against PostgreSQL or MySQL, tracking applied versions in `schema_migrations`.

### Inspecting & Running Cron Jobs (`conduit cron`)

```bash
conduit cron list main.cdt
conduit cron run main.cdt cleanup_sessions
conduit cron run --sandbox --allow-write=./logs main.cdt cleanup_sessions
conduit cron print main.cdt
```

Lists declared `schedule` jobs, runs a single job immediately, or prints ready-to-paste `crontab` lines to `stdout` without modifying the host system.

### Runtime Permissions & Sandbox

> [!IMPORTANT]
> Bare invocations (`conduit run main.cdt`, `watch`, `test`, `cron run`) allow all host capabilities by default for local convenience. **Always pass `--sandbox` (or scoped `--allow-*` flags) when running `.cdt` programs or `.cdtb` bundles from untrusted sources.**

| Flag | Effect |
| :--- | :--- |
| `--sandbox`, `--deny-all`, `--no-permissions` | Deny all host capabilities (filesystem, network, subprocesses, environment) by default |
| `--allow-all`, `-A` | Explicitly allow all host capabilities (can still be narrowed with `--deny-*`) |
| `--allow-read[=paths]`, `--deny-read[=paths]` | Allow/deny filesystem reads (comma-separated paths) |
| `--allow-write[=paths]`, `--deny-write[=paths]` | Allow/deny filesystem writes and mutations (comma-separated paths) |
| `--allow-net[=hosts]`, `--deny-net[=hosts]` | Allow/deny outbound/inbound network access (`host`, `host:port`, `*.domain:port`, `:port`, `[ipv6]:port`) |
| `--allow-run[=cmds]`, `--deny-run[=cmds]` | Allow/deny subprocess execution (`cdt.process`) |
| `--allow-env[=vars]`, `--deny-env[=vars]` | Allow/deny environment variable reads (`cdt.env`) |

Rules:
- Passing any `--allow-<cap>` automatically sandboxes all other categories to deny-by-default unless `--allow-all` is also given.
- Explicit `--deny-*` rules always win over `--allow-*` rules (including `-A`), and filesystem paths resolve symlinks and `..` components against the working directory at startup.
- Child VMs created via `spawn`, HTTP server workers, `cdt.cron`, and `cdt.app` inherit the active permission policy automatically.

### Running Tests (`conduit test`)

```bash
conduit test
conduit test math_test.cdt
conduit test tests/ --filter auth --fail-fast
conduit test tests/ --coverage
```

Executes top-level `test "<name>" { ... }` blocks in isolated VM instances using built-in `assert`, `assert_eq`, `assert_ne`, and `fail` assertions, and returns a non-zero exit code if any test fails or fails to compile.

Tests also support:
- Lifecycle hooks: `before_each { ... }` and `after_each { ... }` (`after_each` always runs even when a test fails).
- Reusable fixtures: `fixture name() -> T { ... }` injected via `test "name"(name) { ... }`.
- Table-driven tests: `test "adds" for (a, b, sum) in [(1, 2, 3), (4, 5, 9)] { assert_eq(a + b, sum) }`.
- Test-only mocking: `stub(target_fn, replacement)`, `unstub(target_fn)`, and `mock_calls(target_fn) -> Int` (verified at compile time; disallowed outside tests/hooks/fixtures).
- Code coverage: `--coverage` prints per-file and total line & function coverage percentages.

### Inspecting Routes & Generating OpenAPI (`conduit routes`, `conduit openapi`)

```bash
conduit routes main.cdt
conduit openapi main.cdt --title "My Service" --server http://127.0.0.1:8080 -o openapi.json
```

Inspects declarative `router` schemas, group/route middleware, CORS/static directives, typed JSON request contracts (`@validation.*`), and inferred handler JSON/text responses to display a formatted route table or emit an OpenAPI 3.0.3 specification.

### Linting Code (`conduit lint`)

```bash
conduit lint
conduit lint main.cdt --deny-warnings
conduit lint src/ --ignore prefer-compound-assign,empty-block
conduit lint main.cdt --json
```

Runs static and type-aware lint checks (`discarded-error`, `unreachable-code`, `self-comparison`, `sql-interpolation`, `unused-var`, `unused-param`, `unnecessary-mut`, `unused-import`, `redundant-bool`, `prefer-compound-assign`, `prefer-map-literal`, `empty-block`). Individual rules can be suppressed inline with `// lint-ignore: <rule>` (same line or preceding line) or via `--ignore`. Passing `--deny-warnings` exits with code `1` when any lint finding is reported.
