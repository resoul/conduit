# `cli_tool` Example

Multi-module Conduit CLI tool (`CdtCurl`) showcasing the declarative `cli` DSL, `.env` + `config` validation (`@validation.regex`), `http.Client` & `router` (`DemoApi`), `|>` collection pipelines, `cdt.chan` / `spawn` / `process.pipe`, and linear-time `cdt.regex` + `fs.glob` search (`grep`).

## Commands

```bash
conduit check examples/cli_tool/main.cdt
conduit run examples/cli_tool/main.cdt -- --help
conduit run examples/cli_tool/main.cdt -- self_test
conduit run examples/cli_tool/main.cdt -- check --env-file=.env
conduit run examples/cli_tool/main.cdt -- grep "INFO\\s+\\w+" "examples/cli_tool/*.txt"
conduit routes examples/cli_tool/main.cdt
```

Run under capability sandbox:

```bash
conduit run --sandbox --allow-read=examples/cli_tool --allow-env=APP_ENV,MIN_SCORE,APP_TAG \
  examples/cli_tool/main.cdt -- grep "INFO" "examples/cli_tool/*.txt"
```
