# Contributing

## Development setup

Prerequisites:

- Go (the version in `go.mod`, currently 1.26)
- PostgreSQL, for running the server and the store tests
- Node.js and npm, for the web UI

```sh
git clone https://github.com/SREsAreHumanToo/ARTEX-CC.git
cd ARTEX-CC
make build   # builds the web UI, then ./artex-cc
make ci      # fmt-check + vet + golangci-lint + test, same as CI
```

To build only the Go binary (skips the web UI): `go build ./cmd/artex-cc`.

To run the server against a local database, point `ARTEX_PG` (or `--pg`) at it. `make dev` prints the commands for the Go server and the Vite dev server.

## Testing

```sh
# Unit tests (no external dependencies)
go test ./...

# A single package
go test ./tools/...

# Database tests (requires a PostgreSQL instance); -p 1 because they share the database
ARTEX_TEST_PG="postgres://localhost/ccartex_test" go test -p 1 ./store/... ./api/... ./cmd/artex-cc/...

# Web UI unit tests (after npm ci in web/)
cd web && npm test
```

Database tests are skipped when `ARTEX_TEST_PG` is not set, so `go test ./...` is safe to run without a database.

## Code style

- Go code must be formatted with `gofmt -s`. CI runs `make fmt-check`; run `make fmt` to fix.
- `go vet ./...` and `make golangci-lint` (configured in `.golangci.yml`) must pass. CI runs golangci-lint v2.15.0.
- `make lint` type-checks the web UI.

## Dependencies

`THIRD_PARTY_NOTICES` has the licenses of everything the binaries contain and
ships with each release. Run `make notices` and commit the file when you add or
remove a Go module or npm package.

CI fails when a component is missing or its license changed. A version bump
only gives a warning, so Dependabot's pull requests stay mergeable, and the
release build writes the file again with the versions it links. The script stops
at a license that is not on its list: check that the license allows
distribution under AGPL-3.0 and what it asks for before adding it.

## Adding a tool

Tools live in `tools/` and are grouped by file: `asset_tools.go`,
`exploration_tools.go`, `finding_tools.go`, `credential_tools.go`,
`scope_tools.go`, `engagement_tools.go`, `report_tools.go`,
`traffic_tools.go`, `evidence_tools.go`, `enrich_tools.go`, `ingest_tools.go`,
`activity_tools.go`, `intent_tools.go`, `changes_tools.go`,
`target_change_tools.go`, `lease_tools.go`, `wrapup_tools.go`,
`export_tools.go`, `oob_tools.go`, `cve_tools.go`.

1. Write a `makeYourTool(store Store, ...) Tool` function in the appropriate
   file, following the pattern of the existing tools. Set its `Category` to
   one of `tools.Categories` in `tools/tool.go`; `mcpserver/catalog_test.go`
   fails on an unknown one.
2. Register it in its group's `Register*Tools` function.
3. If it needs a new store method, add it to the `Store` interface in
   `tools/deps.go` and implement it in `store/`.
4. Update the tool count in `TestCatalogCount` (`mcpserver/catalog_test.go`),
   and the proxy-only count there for a traffic tool.
5. Run `cd site && npm run gen-tools` to regenerate the tool count in
   `README.md`, `CLAUDE.md` and the architecture diagrams. CI fails if they
   are out of date; don't edit them by hand.

Most tool groups are registered in `RegisterAll` via their `Register*Tools`
function. Traffic tools are the exception: they also depend on a
`*traffic.Traffic` instance and are registered separately in `cmd/artex-cc/`
when the `--proxy` flag is set. Evidence tools are registered there too, since
they need the evidence store, and so are the out-of-band tools, when `--oob` is
set, and `cve_lookup`, when `--cve-lookup` is. All of them are registered again in
`mcpserver/switch.go` when `switch_engagement` rebuilds the registry, and in
`Catalog()` in `mcpserver/catalog.go`. Those files change only when you add a
whole new group.

The `Tool` struct has `Name`, `Description`, `Category`, `Schema`, and `Run`.
The schema uses the helper functions in `tools/helpers.go` (`obj`, `str`,
`enm`, etc.).
`ReadOnly: true` marks tools that don't modify state.

## Submitting changes

- Fork the repo and create a branch from `main`, named with a prefix: `feat/`, `fix/`, `chore/`, `docs/`, or `test/` (for example `fix/report-filename`).
- Keep commits small and focused: one logical change per commit, and one logical change per pull request.
- Run `make ci` before pushing. CI must pass before a PR is merged.
- Open a pull request against `main` with a short description of what changed
  and why.
