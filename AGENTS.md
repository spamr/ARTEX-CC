# Agents

Instructions for AI agents contributing to the ARTEX codebase.

## Build and test

```sh
go build ./...
go test ./...
go vet ./...
```

Database tests need PostgreSQL and are skipped without the env var:

```sh
ARTEX_TEST_PG="postgres://localhost/ccartex_test" go test -p 1 ./store/... ./api/... ./cmd/artex-cc/...
```

`go test ./...` is always safe to run without a database.

## Project structure

```
cmd/artex-cc/      CLI entrypoint: serve, init, health, tools, identity, web-info, web-password, wrapup, traffic, claude-account, credentials, claude-login-server, completion, version (plus internal hook, exec-shell)
store/             PostgreSQL data layer (assets, graph, findings, credentials, coverage)
store/migrations/  Numbered SQL migrations, embedded at build time
mcpserver/         MCP protocol server (stdio and HTTP transports)
tools/             Tool implementations registered with the MCP server
api/               REST API and auth for the web UI, chat runner, Intercept, wrap-up, executor egress firewall
web/               Web UI (React, Vite, Tailwind)
config/            Configuration loading and engagement state (.artex.json)
identity/          Signed client identity tokens (X-Artex-Identity)
plugin/            Exec plugin discovery and registration
audit/             Audit streams (target, agent, anthropic), detections and alerts, retention
audit/schema/      Published audit record schema (v1.json)
audit/schematest/  Checks emitted records against the schema and golden fixtures
traffic/           Recording MITM proxy (target and Anthropic streams, attribution tags, audit events), SOCKS5 listener, replay, HAR export; rewrite engine and external traffic ingest not wired up yet
traffic/rewrite/   Rule-based request/response rewriting
traffic/hookvm/    Sandboxed expression evaluator for rewrite hooks
evidence/          Evidence capture and storage
report/            Markdown report generation with quality analysis
oob/               Client of an interactsh server for out-of-band callbacks; fetches on demand and stores them per engagement
oob/oobtest/       Stand-in interactsh server for tests
nvd/               Client of the NVD API, for cve_lookup: product names, rate limit, CVEs not analyzed yet
egress/            Per-host pacing (ARTEX_NOISE_PROFILE) for proxy traffic and the enrich HTTP probe
enrich/            DNS and HTTP enrichment logic
ingest/            Scanner output parsers (nmap, nuclei, httpx, ffuf, masscan)
redact/            Masks secrets in text and JSON, for ARTEX_MCP_MASK_CREDENTIALS
internal/atomicfile/ Replaces small files whole, so a full disk cannot cut them
internal/fsperm/   Restricts files written by earlier versions to their owner
internal/hostname/ Tells host names from file names in commands, for the scope checks
wordlists/         ffuf wordlists, installed in /opt/wordlists in the Docker image
eval/              Evaluation harness
```

## Module

```
github.com/SREsAreHumanToo/ARTEX-CC
```

## Database

PostgreSQL is the only backend. Connection string comes from `--pg` or `ARTEX_PG`. `store/schema.sql` is the baseline the migrations build on, applied before them. It is frozen: older versions edited it, but it cannot be applied again to a database that has migration 0021, which a new checksum would cause, so every change goes in a migration. Migrations in `store/migrations/` are embedded via `//go:embed`, checksummed, and applied in order. Add new migrations as `store/migrations/NNNN_slug.sql` with the next sequence number.

## Key interfaces

`tools.Store` in `tools/deps.go` is the central interface. It defines every data-layer method the tools call. `store.Store` implements it (`var _ tools.Store = (*Store)(nil)` in `store/store.go`). The mock in `tools/tools_test.go` (`mockStore`) must also satisfy it. When you add a Store method, update all three: the interface, the real implementation, and the mock.

## Tool registration

Tools are defined in `tools/`, grouped by file: `asset_tools.go`, `exploration_tools.go`, `finding_tools.go`, `credential_tools.go`, `scope_tools.go`, `engagement_tools.go`, `report_tools.go`, `traffic_tools.go`, `evidence_tools.go`, `enrich_tools.go`, `ingest_tools.go`, `activity_tools.go`, `intent_tools.go`, `changes_tools.go`, `target_change_tools.go`, `lease_tools.go`, `wrapup_tools.go`, `export_tools.go`, `oob_tools.go`, `cve_tools.go`.

Each group has a `Register*Tools` function, and a new tool goes in its group's function. Most groups are called from `tools/register.go` (`RegisterAll`). Traffic tools are the exception: they depend on `*traffic.Traffic` and are registered separately in `cmd/artex-cc/main.go` when `--proxy` is set. Evidence tools also register separately (they need the evidence store), and so do the out-of-band tools (`startOOB` in `cmd/artex-cc/oob.go`, when `--oob` is set) and `cve_lookup` (`startCVELookup` in `cmd/artex-cc/cve.go`, when `--cve-lookup` is set). All of them are registered again in `mcpserver/switch.go` when `switch_engagement` rebuilds the registry, and in `Catalog()` in `mcpserver/catalog.go`.

A `Tool` has `Name`, `Description`, `Category`, `Schema`, and `Run`. Set `Category` to one of `tools.Categories` (`tools/tool.go`); `mcpserver/catalog_test.go` fails on an unknown one. Schemas use the helpers in `tools/helpers.go` (`obj`, `str`, `enm`, etc.). Set `ReadOnly: true` on tools that don't modify state.

Adding or removing a tool breaks `TestCatalogCount` in `mcpserver/catalog_test.go` (and the proxy-only count there, for traffic tools): update the counts, then run `cd site && npm run gen-tools` to regenerate the tool count in `README.md`, `CLAUDE.md` and the architecture diagrams, which CI checks. Don't edit those generated counts by hand.

## Code style

- Use `log/slog` for logging. No `log.Printf`, no `fmt.Printf` to stderr.
- Match the existing style in whatever file you are editing.
- No comments that restate what the code does. Comment only non-obvious constraints.
- Errors are returned, not logged and swallowed.

## Branch workflow

Feature branches off `main`, PRs reviewed before merge. Run `make ci` (gofmt check, `go vet`, golangci-lint, `go test`) before pushing. CI runs the same checks.
