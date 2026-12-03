# Conduit Examples

Three multi-module application examples plus a dedicated testing showcase demonstrating the Conduit standard library, DSL blocks, capability sandbox, and CLI tooling (`conduit check`, `conduit test`, `conduit routes`, `conduit openapi`, `conduit run`, `conduit db`, `conduit cron`).

| Example | Highlights | Run / Inspect |
| :--- | :--- | :--- |
| [web_app](web_app/README.md) | Declarative `app` (`config`, `http`, `schedule`, `shutdown`, LIFO hooks), JWT `guard` (`cdt.jwt`), `rate_limit` & `compress`, cookies/forms/multipart uploads (`http.cookie`, `req.form()`, `req.multipart()`, `path.safe_join`), `.env` loader (`env.load_dotenv`), `@validation.regex`, PostgreSQL & MySQL `cdt.db` models/migrations, WAL `cdt.cache`, OS `cdt.lock`, OpenAPI 3.0.3 | `conduit run web_app/main.cdt` / `conduit openapi web_app/main.cdt` |
| [worker_queue](worker_queue/README.md) | Zero-dependency RESP2 `cdt.redis` client (`defer r.close()`, Lua distributed locks), declarative `worker` pools & `cdt.chan`, tagged-union `JobPayload`, Thompson NFA `cdt.regex` redaction & capture scanning, `@validation.regex` + `@validation.uuid`, `fs.glob` / `fs.walk` / `fs.copy` | `conduit check worker_queue/main.cdt` (plus `docker compose` for live Redis 7) |
| [cli_tool](cli_tool/README.md) | `cli` DSL (`CdtCurl`), `.env` + `config` validation (`@validation.regex`), `http.Client` & `DemoApi` (`cors`, `group`, `@http.query`, `@http.status`), `\|>` collection pipelines, `spawn` + `cdt.chan` + `process.pipe`, `cdt.regex` + `fs.glob` (`grep`) | `conduit run cli_tool/main.cdt -- self_test` / `conduit routes cli_tool/main.cdt` |
| [testing](testing/README.md) | Dedicated `conduit test` guide (`*_test.cdt`): `assert` / `assert_eq`, `ValidationError` matching, `cdt.regex`, in-memory `r.dispatch(...)` HTTP/rate-limit/cookie/form tests, `fs.create_temp_dir` + `defer fs.remove`, `.env` loading, `worker` + `cdt.chan`, headless `app.start`/`stop` | `conduit test testing` (`conduit test examples`) |
