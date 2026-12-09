# `testing` Example

Dedicated guide showing how to structure and write Conduit tests (`*_test.cdt`) using `conduit test`.

## Files

- `service.cdt` — Sample domain logic, `@validation.*` structs, `cdt.regex` helpers, `OrderApi` router (JSON + forms + cookies), declarative `worker`, and lifecycle hooks
- `service_test.cdt` — Idiomatic `test "..." { ... }` suite covering:
  - `assert` / `assert_eq` and error-union checks (`ValidationError`)
  - `cdt.regex` helper tests
  - In-memory HTTP router testing with `r.dispatch(http.Request(...))` (`422` validation, `req.form()`, `resp.cookie()`)
  - Isolated filesystem & `.env` tests (`fs.create_temp_dir` + `defer fs.remove(dir)`, `fs.glob`, `env.load_dotenv`)
  - Concurrency & lifecycle tests (`cdt.chan`, `spawn`, `worker`, `app.start` / `svc.stop()`)
  - Language `0.4.6` features (`var` CoW field/index mutations & `list.set`, `interface` / `impl` / `<T: Bound>`) and upgraded `conduit test` tooling (`fixture`, table-driven `test ... for`, test-only `stub` / `mock_calls` / `unstub`, and `--coverage`)

## Commands

Run all tests in this example (with optional coverage report):

```bash
conduit test examples/testing
conduit test examples/testing --coverage
```

Filter tests by name or stop on first failure:

```bash
conduit test examples/testing --filter router
conduit test examples/testing --fail-fast
```
