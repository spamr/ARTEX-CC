---
title: Configuration
description: Commands, flags, environment variables, credential encryption and proxy CA trust.
---

ARTEX reads its PostgreSQL connection string from `--pg` or the `ARTEX_PG` environment variable. The engagement state lives in `.artex.json` in the data directory (`--data`, defaults to `.`).

## Commands

| Command | What it does |
|---------|--------------|
| `artex-cc serve` | Start the MCP tool server (stdio or HTTP) |
| `artex-cc init` | Create the schema and a new engagement, generate the proxy CA |
| `artex-cc health` | Check PostgreSQL, the schema and optionally the traffic database |
| `artex-cc tools` | List the MCP tool catalog, marking the proxy-only tools (`--json` for machine output) |
| `artex-cc identity` | Issue, rotate or inspect `X-Artex-Identity` tokens for HTTP clients (see [MCP clients](/docs/mcp-clients/#separate-claim-holders)), and print tagged proxy URLs with `identity proxy-tag` (see [Attribution tags](#attribution-tags)) |
| `artex-cc web-info` | Print the web UI URL, how to log in (the setup token while no password is set) and where the MCP bearer and proxy credentials are, read from `--data` |
| `artex-cc web-password` | Set the web UI password from a prompt or stdin and end every web UI session, also while `serve` runs; `--hash` prints a bcrypt hash instead (see [Password file](/docs/web-ui/#password-file)) |
| `artex-cc wrapup signal` | Set or clear one automatic [wrap-up](/docs/hands-free/#wrap-up) window from a usage figure, for a statusline or another feed (see [`wrapup signal` flags](#wrapup-signal-flags)) |
| `artex-cc claude-account` | Add, list, check or remove the [Claude accounts](#claude-accounts) web UI chat conversations can run as, instead of the server's own login |
| `artex-cc traffic purge` | Delete recorded traffic older than a date, except what is cited as evidence (see [`traffic purge` flags](#traffic-purge-flags)) |
| `artex-cc claude-login-server` | Run web UI Claude sign-ins for a `serve` in another container (see [The claude-login service](#the-claude-login-service)) |
| `artex-cc credentials rekey` | Encrypt every stored password, asset login and Claude account API key with the current `ARTEX_CREDENTIAL_KEY` (see [Rotating the key](#rotating-the-key)) |
| `artex-cc assets set-aside` | List, assign or delete the asset logins and details that the upgrade to assets per engagement set aside (see [`assets set-aside`](#assets-set-aside)) |
| `artex-cc completion` | Print a shell completion script (`bash`, `zsh`, `fish`) |
| `artex-cc version` | Print the version (`--json` for build details) |

```sh
# Serve over stdio (Claude Code)
artex-cc serve --stdio --pg "postgres://localhost/ccartex"

# Serve with the recording proxy
artex-cc serve --stdio --pg "postgres://localhost/ccartex" --proxy 127.0.0.1:8788

# Serve over HTTP (other clients), with the web UI
artex-cc serve --listen localhost:9400 --pg "postgres://localhost/ccartex" --web

# Start a new engagement
artex-cc init --pg "postgres://localhost/ccartex" --goal "Bug bounty: corp.example.com"
```

## `serve` flags

| Flag | Purpose | Default |
|------|---------|---------|
| `--pg DSN` | PostgreSQL connection string (or `ARTEX_PG`) | none, required |
| `--stdio` | Use the stdio transport instead of HTTP | off |
| `--listen ADDR` | HTTP listen address (or `ARTEX_LISTEN`). Without `--web`, a non-loopback address requires `ARTEX_MCP_TOKEN`, and so does any address when `serve` runs as root on Linux, since `capture_command_output` then runs commands as an executor user that can reach loopback | `localhost:9400` |
| `--web` | Enable the [web UI](/docs/web-ui/) and REST API. `/mcp` then requires a bearer token, generated once into `mcp-token` in the data directory (or `ARTEX_MCP_TOKEN`), and `serve` prints a [startup banner](/docs/web-ui/#authentication) | off |
| `--auth` | Require password login for the web UI on a loopback listener (or `ARTEX_AUTH`). Always on when agents' commands run on this host as executor users (`serve` as root on Linux) or the chat shell is on, since they can reach a loopback listener | off |
| `--allowed-host HOST` | Accept `HOST` from a same-host reverse proxy, in the `Host` header and in the `Origin` of web UI writes (or `ARTEX_ALLOWED_HOSTS`). Repeat the flag or separate hosts with commas. Forces `--auth` with `--web`, requires `ARTEX_MCP_TOKEN` without it, and `serve --stdio` refuses to start with it. See [Behind a reverse proxy](/docs/web-ui/#behind-a-reverse-proxy) | none |
| `--proxy ADDR` | Start the recording MITM proxy on `ADDR`, such as `127.0.0.1:8788`. A bare `:8788` binds loopback only. A non-loopback address such as `0.0.0.0:8788` requires `ARTEX_PROXY_AUTH`, logs a warning, and answers clients other than loopback with 407 unless they send those credentials. See [Recording proxy](#recording-proxy) | off |
| `--socks5 ADDR` | Start a [SOCKS5 listener](#socks5-listener) on `ADDR`, such as `127.0.0.1:1080`, that records the raw TCP streams it relays (or `ARTEX_SOCKS5`). Needs `--proxy`. A bare `:1080` binds loopback only; a non-loopback address requires `ARTEX_PROXY_AUTH`, like `--proxy` | off |
| `--oob URL` | Register with the self-hosted interactsh server at `URL` for [out-of-band interactions](#out-of-band-interactions) and register the `oob_url`, `oob_interactions`, `oob_interaction` and `bind_finding_oob` tools (or `ARTEX_OOB_URL`) | off |
| `--cve-lookup` | Register [`cve_lookup`](#cve-lookup), which sends product names and versions to the NVD to find their known vulnerabilities (or `ARTEX_CVE_LOOKUP=1`) | off |
| `--data DIR` | Directory for traffic, evidence and the engagement config | `.` |
| `--audit-dir DIR` | Directory for the [audit log](#audit-log) (or `ARTEX_AUDIT_DIR`). The audit log is always on | `<data>/audit` |
| `--claude-bin PATH` | `claude` CLI used by the web UI chat (or `ARTEX_CLAUDE_BIN`) | `claude` |
| `--plugin-dir DIR` | Plugin directory (or `ARTEX_PLUGIN_DIR`) | `~/.artex/plugins` |
| `--no-plugins` | Disable plugin loading | off |
| `--require-identity` | Refuse intent claims from callers without a verified `X-Artex-Identity` (or `ARTEX_REQUIRE_IDENTITY`). HTTP only; `serve --stdio` refuses to start with it. See [Requiring an identity](/docs/mcp-clients/#requiring-an-identity) | off |
| `--timeout N` | Graceful shutdown timeout in seconds | `30` |
| `--debug` | Debug-level logging | off |
| `--log-format FORMAT` | Format of the [server log](#server-log) on stderr, `text` or `json` (or `ARTEX_LOG_FORMAT`) | `text` |
| `--version` | Print the version and exit | off |

Without `--proxy`, the `traffic_*` tools, `bind_finding_traffic` and `bind_fact_traffic` are not registered. `artex-cc tools` marks the proxy-only ones.

See [Plugins](/docs/plugins/) for how the plugin directory is scanned and what a plugin receives and returns.

## `init` flags

| Flag | Purpose | Default |
|------|---------|---------|
| `--pg DSN` | PostgreSQL connection string (or `ARTEX_PG`) | none, required |
| `--goal TEXT` | Engagement goal | |
| `--description TEXT` | Target description | |
| `--end-time TIME` | End of the engagement window, in RFC 3339, such as `2026-12-31T23:59:59Z`. `graph_overview` shows agents the time left and warns from 24 hours before the end | none |
| `--data DIR` | Where to write `.artex.json` and the proxy CA. Created 0711 if missing, like `serve` does | `.` |
| `--dry-run` | Show what would be created without creating it | off |
| `--format FMT` | Output format, `text` or `json` | `text` |
| `--agent-scope-auto-approve` | Store `"agent_scope_auto_approve": true` in `.artex.json`, so agents' scope widening is enforced at once instead of waiting for your approval on the [Scope page](/docs/web-ui/#scope). For unattended runs only; see [Agent scope auto-approve](/docs/web-ui/#agent-scope-auto-approve) | off |
| `--version` | Print the version and exit | off |

## `health` flags

`health` pings PostgreSQL, checks that the schema exists and reports its migration version and the number of engagements. With `--data` it also checks the traffic database. It exits non-zero when a check fails.

| Flag | Purpose | Default |
|------|---------|---------|
| `--pg DSN` | PostgreSQL connection string (or `ARTEX_PG`) | none, required |
| `--data DIR` | Data directory whose traffic database to check | none (skipped) |
| `--format FMT` | Output format, `text` or `json` | `text` |
| `--timeout D` | Time limit for the checks, as a Go duration such as `10s` | `5s` |

## `wrapup signal` flags

`wrapup signal` writes one automatic window of the engagement's [wrap-up](/docs/hands-free/#wrap-up) state and notifies running web UIs, for sources outside `serve` such as the [statusline bridge](/docs/hands-free/#feeding-wrap-up-from-the-statusline). It finds the engagement as `serve` does, from `.artex.json` in `--data`. It never creates a database or migrates one: it refuses a database that `serve` or `init` of the same version has not migrated, with `database schema is behind or ahead of this binary`, and gives up on an unreachable server within a few seconds (a `connect_timeout` in the DSN overrides the 3-second default). The whole call is bounded at 10 seconds. It prints nothing and exits 0 on success, and it does nothing (still exiting 0) when `ARTEX_WRAPUP=off`. It exits 2 on bad flags or an invalid signal, checked before it connects, and 1 on any other failure, with the reason on stderr.

| Flag | Purpose | Default |
|------|---------|---------|
| `--pg DSN` | PostgreSQL connection string (or `ARTEX_PG`) | none, required |
| `--data DIR` | Data directory holding the engagement's `.artex.json` | `.` |
| `--window W` | `five_hour`, `seven_day`, `spend` or `budget`. Manual requests use the web UI or `request_wrapup` instead | none, required |
| `--utilization F` | Fraction of the window used, from 0 to 1 | |
| `--used-percentage P` | The same as a percentage from 0 to 100, as Claude Code reports it; above 100 counts as 100 | |
| `--level L` | `none`, `soft` or `hard`, overriding the level the utilization maps to. With `none`, clears the window | from the utilization |
| `--resets-at T` | When the window resets, as Unix epoch seconds or RFC 3339, at most 31 days ahead. The state ends then; without it, 30 minutes after the last signal. A time already past counts as none | none |
| `--reason TEXT` | Reason agents see, up to 500 characters. Keep it the same across calls, so only level changes show up as changes | `<window> usage reached the <level> wrap-up threshold` |
| `--source TEXT` | What sent the signal, shown with the state, up to 100 characters | `cli` |

Pass `--utilization`, `--used-percentage` or `--level`, and at most one of the first two. Without `--level`, the utilization maps to `soft` at `ARTEX_WRAPUP_SOFT` or above (`ARTEX_WRAPUP_WEEKLY_SOFT` for `seven_day`) and to `none` below, which clears the window. It maps to `hard` at `ARTEX_WRAPUP_HARD` or above for `five_hour` and `seven_day`, and only at 1 (the whole cap) for `spend` and `budget`. A cost feed sends its share of the budget the same way: `--window spend --utilization 0.9`. The thresholds are read by the process that runs `wrapup signal`, so for the statusline bridge they come from Claude Code's environment.

```sh
artex-cc wrapup signal --data ./pentest --window five_hour --utilization 0.93 --resets-at 1767225600
artex-cc wrapup signal --data ./pentest --window seven_day --used-percentage 41.2
artex-cc wrapup signal --data ./pentest --window budget --level hard --reason "budget spent"
```

## Environment variables

Each variable is a fallback for the matching flag; a flag on the command line wins.

| Variable | Flag | Purpose | Default |
|----------|------|---------|---------|
| `ARTEX_PG` | `--pg` | PostgreSQL connection string | none, required |
| `ARTEX_LISTEN` | `--listen` | HTTP listen address for `serve` | `localhost:9400` |
| `ARTEX_MCP_TOKEN` | | Bearer token `/mcp` requires. Without `--web`: required for a non-loopback `--listen`, and on loopback when `serve` runs as root on Linux; optional otherwise. With `--web`, it replaces the token `serve` otherwise generates once and keeps in `mcp-token` in the data directory. See [MCP clients](/docs/mcp-clients/#generic-stdio) | none |
| `ARTEX_AUTH` | `--auth` | Require password login for the web UI on a loopback listener (`1`/`true`). Non-loopback listeners, any server with allowed hosts, and any server whose agents' commands run on the same host as executor users or through the chat shell, always require it. | off |
| `ARTEX_ALLOWED_HOSTS` | `--allowed-host` | Comma-separated hosts a same-host reverse proxy may send as `Host` or `Origin`. Ignored when `--allowed-host` is given | none |
| `ARTEX_COOKIE_SECURE` | | Override the `Secure` flag on the web UI session cookie (`1`/`true` or `0`/`false`). Unset, the cookie is `Secure` when allowed hosts are set. `false` sends the session cookie in cleartext over any plain-HTTP hop between the browser and ARTEX. Any value that is not a boolean is a startup error. See [Behind a reverse proxy](/docs/web-ui/#behind-a-reverse-proxy) | unset |
| `ARTEX_WEB_PASSWORD_FILE` | | File with the web UI password, or its bcrypt hash, read at every start of `serve`. It replaces the setup token and any password set before, and turns password login on. `serve` refuses to start when the file is missing, empty, invalid or accessible to other users. See [Password file](/docs/web-ui/#password-file) | none |
| `ARTEX_CREDENTIAL_KEY` | | Hex-encoded 32-byte AES-256-GCM key for encrypting stored credentials. See [Credential encryption](#credential-encryption) | none (plaintext) |
| `ARTEX_CREDENTIAL_KEY_PREVIOUS` | | The key `ARTEX_CREDENTIAL_KEY` replaces, used only to decrypt while [rotating the key](#rotating-the-key). Setting it without `ARTEX_CREDENTIAL_KEY`, or to the same key, is a startup error | none |
| `ARTEX_MCP_MASK_CREDENTIALS` | | Mask the stored passwords of the current engagement, and of one a call names in `task_id`, in MCP tool results and the `artex://engagement` resource (`1`/`true`). Any value that is not a boolean is a startup error. See [Credential masking](#credential-masking) | off |
| `ARTEX_PROXY_AUTH` | | `user:password` the recording proxy and the SOCKS5 listener require, as Basic `Proxy-Authorization` or SOCKS5 username and password, from clients other than loopback. Required when `--proxy` or `--socks5` is not a loopback address | none |
| `ARTEX_PROXY_REQUIRE_TAG` | | Answer `407` to every CONNECT or plain-HTTP request through the recording proxy that carries no valid [attribution tag](#attribution-tags), loopback clients included, and refuse such SOCKS5 clients during authentication (`1`/`true`). Any value that is not a boolean is a startup error | off |
| `ARTEX_LOG_FORMAT` | `--log-format` | Format of the [server log](#server-log): `text` or `json`. Any other value stops `serve` | `text` |
| `ARTEX_SOCKS5` | `--socks5` | Address of the [SOCKS5 listener](#socks5-listener) | off |
| `ARTEX_AGENT_PROXY` | | Give each web UI chat conversation's `claude` the recording proxy and CA variables, tagged `chat/<conversation id>`, so its own HTTP traffic is recorded and its Anthropic API traffic goes to the [Anthropic stream](#claude-codes-own-api-traffic) (`0`/`false` to opt out; its `Bash` commands use the proxy either way). Needs `--proxy`. Observational only: tools that ignore the proxy variables, non-HTTP protocols and DNS bypass it. Any value that is not a boolean is a startup error. See [Agent traffic](/docs/web-ui/#agent-traffic) | on |
| `ARTEX_AUTONOMOUS` | | Make `graph_overview` results open with `operating_mode`, which tells the agent to keep working without asking for hints or to be stopped, until every goal is proven, every surface is tested or a wrap-up says to stop (`1`/`true`). For unattended runs; leave it off for interactive sessions and web UI chats, whose prompt asks the operator what to focus on. Any value that is not a boolean is a startup error. See [Hands-free mode](/docs/hands-free/) | off |
| `ARTEX_INTENT_LEASE` | | How long a `start_intent` claim stays exclusive, in whole minutes (Go duration such as `2m`). Shorten it only for tests and evals | `30m` |
| `ARTEX_CHAT_SHELL` | | Whether web UI chat agents get the `Bash` tool: `auto` gives it when `serve` runs as root on Linux, where each command drops to the executor user; `on` gives it anyway (unsafe without the drop); `off` never. Without the drop, as for `serve` run as an ordinary user, chat agents also get no `capture_command_output` unless this is `on`. Both also need Claude Code 2.1.295 or later. Claude Code's `PowerShell` tool is never given, since the scope gate and the drop wrap only `Bash`. See [Chat shell](/docs/web-ui/#chat-shell) and [Running as an ordinary user](/docs/web-ui/#running-as-an-ordinary-user) | `auto` |
| `ARTEX_APPROVAL_TIMEOUT` | | How long a chat tool call an intercept `ask` rule matches waits for the operator before it is denied, from `1s` to `1h`; `serve` refuses to start with a longer one. See [Intercept rules](/docs/web-ui/#intercept-rules) | `5m` |
| `ARTEX_CHAT_ALLOWED_TOOLS` | | Extra tools web UI chat agents may use without asking, comma-separated: `WebSearch`, `WebFetch`, `WebFetch(domain:HOST)` for one exact host, and `TodoWrite`, as in `WebSearch,WebFetch(domain:docs.example.com)`. Any other entry is a startup error. See [Extra tools](/docs/web-ui/#extra-tools) | none |
| `ARTEX_CHAT_USER_CONFIG` | | Load the server user's own Claude Code settings, plugins, skills and `CLAUDE.md` in web UI chat conversations; off, they load only the runner's settings. Project and local settings never load. See [Chat isolation](/docs/web-ui/#chat-isolation) | off |
| `ARTEX_NOISE_PROFILE` | | Pace traffic to targets: `off`, `quiet` (2 requests/s per host, burst 4), `balanced` (5/s, burst 10) or `aggressive` (20/s, burst 40). Applies to everything through the recording proxy except the [Anthropic stream](#claude-codes-own-api-traffic), to each SOCKS5 connection, and to the `enrich_*` HTTP probe. An unknown name is logged at startup and treated as `off`. See [Pacing](#pacing) | `off` |
| `ARTEX_EGRESS_POLICY` | | What the recording proxy does with a request or CONNECT to a host outside the engagement scope: `alert` lets it through and writes a `scope.out` [audit alert](#audit-log), `block` answers `403` and writes the alert, `observe` lets it through with no `scope.out` alert; the [exfiltration alerts](#exfiltration-alerts) do not depend on it, though `block` leaves no upload for `body.large` to report. Any other value is a startup error. See [Scope policy](#scope-policy) | `alert` |
| `ARTEX_EGRESS_ALLOW` | | Hosts the [scope policy](#scope-policy) never flags or blocks, such as package registries or your own callback server (for an out-of-band domain, [`*.` and the domain](#your-own-requests-to-a-callback-name)): `host`, `host:port`, `*.domain` for its subdomains, an IP address (`[v6]:port` with a port) or a CIDR, separated by commas or spaces, where `#` starts a comment; or the path of a file holding them. An entry that is none of these, such as `*.` or `host:99999`, is a startup error | none |
| `ARTEX_EXFIL_DOMAINS` | | Changes the list of known exfiltration services the `dest.exfil` [audit alert](#audit-log) covers: a host (with its subdomains), `host:port`, `*.domain`, `host/path`, an IP address or a CIDR adds an entry, `-host` exempts a host and its subdomains, and `-*` drops the bundled entries. Separated, commented and read from a file as `ARTEX_EGRESS_ALLOW` is; an invalid entry is a startup error. See [Exfiltration alerts](#exfiltration-alerts) | bundled list |
| `ARTEX_ANTHROPIC_HOSTS` | | Extra hosts for the recording proxy's [Anthropic stream](#claude-codes-own-api-traffic), comma-separated: `host`, `host:port`, or `*.domain` for its subdomains. Add gateways and cloud endpoints such as `bedrock-runtime.us-east-1.amazonaws.com` | none (the defaults and the host of `ANTHROPIC_BASE_URL` always apply) |
| `ARTEX_ANTHROPIC_BODIES` | | Keep request and response bodies of the [Anthropic stream](#claude-codes-own-api-traffic) in `<data>/traffic-anthropic/` (`1`/`true`). Off, the store keeps metadata and masked headers only. The audit record never holds bodies. Of a streamed response at most 32 MiB is kept; a longer one has `response_body_truncated: true` | off |
| `ARTEX_EXEC_UID`, `ARTEX_EXEC_GID` | | Where the range of unprivileged uids and gids chat agents' `Bash` commands run as starts. Each conversation gets its own pair from the next 49999 ids; the base id itself is never given out. See [Chat shell](/docs/web-ui/#chat-shell) | `10001` |
| `ARTEX_EXEC_ACCOUNTS` | | Add an `/etc/passwd` and `/etc/group` entry for each conversation's executor id, so tools that look up the current user, such as `ssh`, work. The Docker image sets it; elsewhere it writes to the host's account files | off (`1` in the Docker image) |
| `ARTEX_EXEC_EGRESS` | | Restrict what chat agents' `Bash` commands, and `capture_command_output`, can connect to, with an iptables chain on the executor uids: `proxy` allows only loopback (the recording proxy) and DNS to the system's resolvers, `scope` also allows the in-scope IPs and CIDRs and the addresses in-scope domain names resolve to, other than loopback, link-local, cloud metadata, multicast, the host's own and the database's (refreshed every 30 seconds), `off` restricts nothing. Any other connection fails with an ICMP error (`Host is unreachable`, over IPv6 `Permission denied`), which `nmap` shows as `filtered`, not `closed`. With `proxy` or `scope` the commands run with `no_new_privs`, since packet sockets bypass iptables, so `nmap` SYN, UDP and OS scans and ARP discovery are unavailable to them, and under a seccomp filter that refuses the kinds of socket iptables cannot attribute to them, `io_uring` and 32-bit programs. Needs amd64 or arm64, the privilege drop, `--proxy`, `iptables`, `CAP_NET_ADMIN` and `CAP_SETPCAP`; when any of them is missing, `serve` refuses to start, with or without `--web`. Where `ip6tables` fails and there is no IPv6 beyond loopback, only IPv4 is restricted, with a warning. `docker-compose.yml` grants the capability and sets `scope`; set `off` in `.env` to opt out. Linux only. See [Executor egress](/docs/web-ui/#executor-egress) | `off` (`scope` in Docker) |
| `ARTEX_EXEC_EGRESS_PIN` | | In `scope` mode, hold each in-scope domain name to the addresses its first resolution returned. A later address outside them and the in-scope IPs and CIDRs is not allowed directly, stays reachable through the recording proxy, and raises an `egress.scope_dns_moved` [audit alert](#audit-log). `off` allows such addresses directly and still alerts, for targets behind CDNs whose addresses churn. Pins are kept in memory, so editing a rule or restarting `serve` pins afresh. See [Executor egress](/docs/web-ui/#executor-egress) | `on` |
| `ARTEX_UNOWNED_CHANGE_THRESHOLD` | | How long an unrestored target change may go with no live claim on its restoration before `graph_overview`, `list_changes`, the report and the eval scorecard flag it, in whole minutes. Set it to about two `/loop` intervals if you loop slower than every 5 minutes | `10m` |
| `ARTEX_WRAPUP` | | `off` (or a false boolean) ignores automatic [wrap-up](/docs/hands-free/#wrap-up) signals and reads any automatic wrap-up already stored as none; `request_wrapup`, `clear_wrapup` and the web UI's **Wrap up now** still work. Read per process, so set it on every `serve` sharing the database. Any other value that is not `on` or a boolean is a startup error | `on` |
| `ARTEX_WRAPUP_SOFT` | | Utilization fraction at which an automatic window reaches `soft` wrap-up, for every window but `seven_day`. Read by whatever runs [`wrapup signal`](#wrapup-signal-flags) (Claude Code's environment, for the statusline bridge), and by `serve --web` for the [web UI runner](/docs/hands-free/#web-ui-runner), whose spend budget also turns `soft` at this share | `0.85`, or `ARTEX_WRAPUP_HARD` when that is lower |
| `ARTEX_WRAPUP_WEEKLY_SOFT` | | The same for the `seven_day` window | `0.95`, or `ARTEX_WRAPUP_HARD` when that is lower |
| `ARTEX_WRAPUP_HARD` | | Utilization fraction at which `five_hour` and `seven_day` reach `hard`; `spend` and `budget` reach it only at 1. Each threshold is above 0 and at most 1, and a soft threshold set above it is an error | `0.95` |
| `ARTEX_WRAPUP_GRACE` | | At `hard`, how long a web UI conversation in a turn may go without activity (output, an ARTEX call, or a tool call waiting for an Intercept approval) before the runner stops it, in whole seconds from `1s` to `1h` (Go duration such as `90s`). Also the longest `serve --web` waits at shutdown, one wait shared by all conversations, within `--timeout` less 13 seconds | `3m` |
| `ARTEX_WRAPUP_RESUME` | | Resume web UI conversations a usage limit stopped or paused, or that wrapped up for one, a minute after the window resets (`1`/`true`) | off |
| `ARTEX_WRAPUP_BUDGET_USD` | | Spend budget for the web UI runner over the whole engagement, on wrap-up window `budget`: `soft` at the `ARTEX_WRAPUP_SOFT` share, `hard` at 100%. `0` turns it off | `0` |
| `ARTEX_AGENT_SCOPE_AUTO_APPROVE` | | Enforce agents' scope widening at once instead of holding it pending (`1`/`true`), or force it off (`0`/`false`). Overrides the engagement's `agent_scope_auto_approve` either way and, like it, applies only to the engagement in `.artex.json`, not to one `switch_engagement` moves to; any value that is not a boolean is a startup error. Reopens the scope-widening risk on purpose; see [Agent scope auto-approve](/docs/web-ui/#agent-scope-auto-approve) | the engagement's setting, else off |
| `ARTEX_REQUIRE_IDENTITY` | `--require-identity` | Refuse intent claims from callers without a verified identity (`1`/`true`). Any value that is not a boolean is a startup error. HTTP only | off |
| `ARTEX_AUDIT_DIR` | `--audit-dir` | Directory for the [audit log](#audit-log) | `<data>/audit` |
| `ARTEX_AUDIT_HEARTBEAT` | | How often each audit stream gets an `artex.heartbeat` record (Go duration of at least `1s`, such as `30s`) | `60s` |
| `ARTEX_AUDIT_RETENTION` | | How long rotated [audit log](#audit-log) files are kept before they are deleted: a Go duration that may start with whole days, such as `7d`, `36h` or `1d12h`. `0` keeps them forever. Covers only the local files | `7d` |
| `ARTEX_AUDIT_RETENTION_TARGET`, `ARTEX_AUDIT_RETENTION_AGENT`, `ARTEX_AUDIT_RETENTION_ANTHROPIC` | | Retention for one stream, overriding `ARTEX_AUDIT_RETENTION` | `ARTEX_AUDIT_RETENTION` |
| `ARTEX_AUDIT_RETENTION_BYTES` | | Size cap per stream, in bytes or with a `KiB`, `MiB` or `GiB` suffix: the oldest rotated files are deleted while a stream's files, the active one included, exceed it. `0` sets no cap | `0` |
| `ARTEX_AUDIT_RETENTION_BYTES_TARGET`, `ARTEX_AUDIT_RETENTION_BYTES_AGENT`, `ARTEX_AUDIT_RETENTION_BYTES_ANTHROPIC` | | Size cap for one stream, overriding `ARTEX_AUDIT_RETENTION_BYTES` | `ARTEX_AUDIT_RETENTION_BYTES` |
| `ARTEX_TRAFFIC_RETENTION` | | How long recorded traffic is kept before `serve --proxy` deletes it: exchanges and raw TCP streams not cited as evidence, and the Anthropic store. The same durations as `ARTEX_AUDIT_RETENTION`, such as `30d`; `0` keeps it forever. An invalid value stops `serve`. See [Traffic retention](#traffic-retention) | `0` |
| `ARTEX_TRAFFIC_RETENTION_ANTHROPIC` | | Retention for the Anthropic store, overriding `ARTEX_TRAFFIC_RETENTION` | `ARTEX_TRAFFIC_RETENTION` |
| `ARTEX_CLAUDE_BIN` | `--claude-bin` | Path to the `claude` CLI used by the web UI chat | `claude` |
| `ARTEX_PLUGIN_DIR` | `--plugin-dir` | Plugin directory | `~/.artex/plugins` |
| `ARTEX_PUBLIC_URL` | | Web UI URL the `serve --web` startup banner and `web-info` show, for a server reached through a published port or another name | the listen address |
| `ARTEX_PUBLIC_PROXY` | | Proxy address the startup banner shows when `serve` runs with `--proxy`, and that `web-info` shows | the `--proxy` address for `serve`; no proxy line for `web-info` |

An invalid `ARTEX_WRAPUP_*` value is a startup error. These set the defaults of the matching fields under **Settings > LLM > Wrap-up** in the web UI; a field saved there takes precedence, and fields never saved there keep following these variables.

The Docker image also reads these on startup:

| Variable | Purpose | Default |
|----------|---------|---------|
| `ARTEX_GOAL` | Name of the engagement created on the first start of a fresh `data` volume; ignored after that. Optional: agents set the working goals with `set_goals`, and `update_engagement` renames it later | `Pentest engagement` |
| `ARTEX_PROXY` | Recording proxy listen address | `0.0.0.0:8788` |
| `ARTEX_PROXY_AUTH` | Proxy credentials for clients outside the container, generated into `/app/data/proxy-auth` when unset | generated |
| `ARTEX_CONTAINER` | Marks the process as running in the ARTEX image, so `web-info` shows the egress line and the compose hint. The image sets it | `1` |

The image also sets `ARTEX_PUBLIC_URL` to `http://localhost:9400` and `ARTEX_PUBLIC_PROXY` to `localhost:8788`. `docker-compose.yml` reads `ARTEX_WEB_PORT` and `ARTEX_PROXY_PORT`, the host ports it publishes on `127.0.0.1` (defaults `9400` and `8788`), and sets those two variables to match. An `ARTEX_PUBLIC_URL` of your own, such as the address of a reverse proxy, takes the place of that one.

### Docker overrides

`docker-compose.yml` passes these variables from your shell into the `artex` container, so `VAR=... docker compose up` works for them: `ARTEX_PG`, `ARTEX_GOAL`, `ARTEX_PUBLIC_URL`, `ARTEX_ALLOWED_HOSTS`, `ARTEX_COOKIE_SECURE`, `ARTEX_WEB_PASSWORD_FILE`, `ARTEX_MCP_TOKEN`, `ARTEX_PROXY_AUTH`, `ARTEX_PROXY`, `ARTEX_SOCKS5`, `ARTEX_CREDENTIAL_KEY`, `ARTEX_CREDENTIAL_KEY_PREVIOUS`, `ARTEX_AGENT_SCOPE_AUTO_APPROVE`, `ARTEX_CHAT_SHELL`, `ARTEX_APPROVAL_TIMEOUT`, `ARTEX_CHAT_USER_CONFIG`, `ARTEX_CHAT_ALLOWED_TOOLS`, `ARTEX_AGENT_PROXY`, `ARTEX_NOISE_PROFILE`, `ARTEX_CVE_LOOKUP`, `ARTEX_NVD_API_KEY`, `ARTEX_EGRESS_POLICY`, `ARTEX_EGRESS_ALLOW`, `ARTEX_EXFIL_DOMAINS`, `ARTEX_TRAFFIC_RETENTION`, `ARTEX_TRAFFIC_RETENTION_ANTHROPIC`, `ARTEX_EXEC_EGRESS`, `ARTEX_EXEC_EGRESS_PIN` and `ARTEX_LOG_FORMAT`, plus `ARTEX_WEB_PORT` and `ARTEX_PROXY_PORT` for the published ports. Left unset or empty, each keeps its default, which for `ARTEX_EXEC_EGRESS` is `scope` in Docker. For example:

```sh
ARTEX_PROXY_AUTH=user:password ARTEX_CREDENTIAL_KEY=$(openssl rand -hex 32) docker compose up -d
```

Keep a credential key somewhere durable and pass the same one on every start, or the stored credentials cannot be decrypted. `ARTEX_PROXY` must stay on a non-loopback address such as `0.0.0.0:8788`, or the published port cannot reach the proxy. Compose reads these values when it creates the container, so after changing one run `docker compose up -d` again rather than `docker compose restart`.

Other variables, such as `ARTEX_INTENT_LEASE`, `ARTEX_REQUIRE_IDENTITY` or `ARTEX_WRAPUP`, do not reach the container. Add them in a `docker-compose.override.yml` next to `docker-compose.yml`, which `docker compose` reads automatically:

```yaml
services:
  artex:
    environment:
      ARTEX_REQUIRE_IDENTITY: "1"
      ARTEX_WRAPUP: "off"
```

The same file can change the PostgreSQL service, for example `command: ["postgres"]` to bring back its checkpoint log lines.

### Docker database password

The compose stack has no fixed database password. On its first start the `postgres` service generates one and keeps it in the `secrets` volume, readable by root only, with a `pgpass` file that the `artex` container reads through `PGPASSFILE`; the default `ARTEX_PG` names no password, and the `pgpass` entry applies to `postgres:5432` only. A data volume created by an earlier version, whose password was `ccartex`, gets a generated one on the first start after upgrading, set before the server starts. To choose the password yourself, set `POSTGRES_PASSWORD` in `.env` next to `docker-compose.yml`; it is written over the stored one on every start, but PostgreSQL applies it only when it creates a new volume. `POSTGRES_USER` and `POSTGRES_DB` in `.env` name the role and database (both `ccartex` by default), and the default `ARTEX_PG` follows them; PostgreSQL also applies those only when it creates a new volume. An `ARTEX_PG` set in `.env` takes the place of the default, and a password in it overrides the `pgpass` file, so one that still carries the old `ccartex` password fails to log in after upgrading; the `artex` container warns about it at start. Remove `ARTEX_PG` from `.env`, or the `:ccartex` from it. To rotate the generated password:

```sh
docker compose exec postgres rm /run/artex-secrets/pg-password
docker compose restart postgres
docker compose restart artex
```

## `traffic purge` flags

`traffic purge` deletes the traffic recorded before a date, with the keep rules of [traffic retention](#traffic-retention), for example when an engagement's contract says how long after the report its data may be kept. It deletes at once, without asking: run it with `--dry-run` first. It can run while `serve` does, and should run as the same user; in Docker, run `docker compose exec artex artex-cc traffic purge --data /app/data --before DATE`.

It cannot see which WebSocket and SSE streams a running `serve` still has open. One that has been idle since before the date is deleted, and what it carries later is not recorded; `serve` logs a warning.

| Flag | Purpose | Default |
|------|---------|---------|
| `--before DATE` | Delete what was recorded before this time. A date such as `2026-01-31` means midnight UTC at its start, so that day is kept; an RFC 3339 time such as `2026-01-31T18:00:00-05:00` names its own zone. A time in the future is refused | none, required |
| `--dry-run` | Print the counts without deleting anything | off |
| `--pg DSN` | PostgreSQL connection string (or `ARTEX_PG`) | none, required |
| `--data DIR` | Data directory of the `serve` that recorded the traffic | `.` |
| `--audit-dir DIR` | Audit log directory, when `serve` uses another than the default (or `ARTEX_AUDIT_DIR`) | `<data>/audit` |

```sh
artex-cc traffic purge --data ./pentest --before 2026-01-31 --dry-run
```

```text
Traffic recorded before 2026-01-31T00:00:00Z
Exchanges:         would delete 5120, kept 9
TCP streams:       would delete 14, kept 2
Anthropic records: would delete 2210, in 12 daily files
```

It exits 2 on bad flags and 1 on any other failure. It refuses a database other than [the one the traffic belongs to](#traffic-retention). Like `wrapup signal`, it refuses a database that a `serve` or `init` of the same version has not migrated.

## `assets set-aside`

ARTEX 0.15.1 and earlier stored an asset once for every engagement that recorded it. The upgrade gives each engagement its own copy, and sets aside what it cannot attribute. No tool, page or export shows that, only this command:

| Command | What it does |
|---------|--------------|
| `artex-cc assets set-aside` | List the entries: id, reason, number of logins, the engagements each can belong to with their goals, and the asset |
| `artex-cc assets set-aside show ID` | Print the details of an entry. Its logins are printed only with `--logins` |
| `artex-cc assets set-aside assign ID... --task N` | Give entries to engagement `N`. With `--all` instead of ids, every entry that lists that engagement |
| `artex-cc assets set-aside purge ID...` | Delete entries for good, and print what was deleted. With `--all` instead of ids, every entry |

The reason says why nothing could tell whose the logins are:

- `shared`: several engagements recorded the asset. Each has its own copy of the details, without the logins, and without the asset's company if the engagement does not name that company itself.
- `former`: one engagement recorded it, and so did a deleted one. When you deleted an engagement and created it again, its own logins are here.
- `orphaned`: no engagement that still exists recorded it. The entry holds all details of the asset, and names no engagement, so assign it by id.

`assign` adds the logins to the engagement's asset, and only the details it lacks. It creates the asset if the engagement does not have it. You can give an entry to any engagement, also one the list does not name. **The logins of a `shared` entry can be another engagement's**, and the engagement you assign it to gets them all. An entry that lists other engagements stays set aside for them until you assign it to each or purge it. Any other is removed once assigned.

`assign` and `purge` act at once, without asking: run them with `--dry-run` first. An entry with a login that cannot be decrypted is not assigned and stays as it is. Deleting the last engagement an entry lists deletes the entry too.

The command connects to `--pg` or `ARTEX_PG`, and can run while `serve` does. Set the same `ARTEX_CREDENTIAL_KEY`, and `ARTEX_CREDENTIAL_KEY_PREVIOUS` if you use it, as for `serve`. In Docker, run `docker compose exec artex artex-cc assets set-aside`.

## Data directory

The data directory holds `.artex.json`, the identity, claim label, audit digest and proxy tag keys (`identity.key`, `owner-label.key`, `audit-hmac.key`, `proxy-tag.key`), captured traffic and the proxy CA under `traffic/`, Claude Code's own API traffic under `traffic-anthropic/`, copies of the proxy CA for agents' tools (`runner-proxy-ca.pem` and `runner-proxy-ca-bundle.pem`), saved evidence under `evidence/`, the [audit log](#audit-log) under `audit/` (unless `--audit-dir` moves it), and with `--web` the web UI's state (`auth.json` with its lock file `auth.lock`, `setup-token.json` until a password is set, `mcp-token`, `mcp-config.json`, conversations, approvals in `approvals.json` and, for older ones, `approvals-archive.jsonl`, settings, chat conversations' MCP and shell files under `chat-mcp/` with the executor ids they were given in `chat-mcp/exec-ids.json`, their hook tokens under `runner-hooks/` and workspaces under `chat-workspaces/`, the [workspace](/docs/web-ui/) under `workspace/`, and [Claude accounts](#claude-accounts) under `claude-accounts/`). In Docker it also holds `proxy-auth`, the generated proxy credentials.

ARTEX writes these owner-only, files 0600 and directories 0700, except what executor users must reach: `traffic/_ca` (0755) with the CA certificate `mitmproxy-ca-cert.pem` in it (0644; the key beside it, `mitmproxy-ca.pem`, is 0600), the two CA copies for agents' tools (0644), and `chat-workspaces/` (0711, traverse only). When `init` or `serve` has to create the data directory it creates it 0711, so other users can reach the public CA certificate in `traffic/_ca` without listing anything else; an existing directory keeps its mode. On the first start after upgrading from a version that wrote them world-readable, and only in a directory that already holds a file only ARTEX writes (such as `.artex.json` or `owner-label.key`), ARTEX removes group and other access from the files and directories it owns there and leaves everything else alone. In a fresh or unrelated directory, such as a project folder with its own `workspace/`, it changes nothing.

Because the files are owner-only, run `init` and `serve` as the same user. A `serve` running as another user cannot read `.artex.json` and exits with `failed to load engagement config`.

## Audit log

`serve` writes an append-only audit log as JSON lines, one file per stream, in `<data>/audit/` or the directory `--audit-dir` (or `ARTEX_AUDIT_DIR`) names. The files are the authoritative record; any other export is a copy. Point a log shipper such as Filebeat, Grafana Alloy, Vector, Fluent Bit or the Datadog Agent at `*.jsonl` in that directory.

| File | Stream |
|------|--------|
| `target.jsonl` | Traffic to targets and [out-of-band callbacks](#out-of-band-interactions) |
| `agent.jsonl` | MCP tool calls and Claude Code hook events |
| `anthropic.jsonl` | Anthropic API requests |

`serve` creates all three at startup, so a shipper can attach before the first event, and writes an `artex.audit_config` record to each with `artex.audit_config.hash`, a SHA-256 over the effective audit settings (directory, rotation size, line cap, heartbeat interval and every stream's retention), plus that stream's `artex.audit_config.retention_s` and `artex.audit_config.max_bytes` (`0` for none). A hash that differs from the previous run's means the audit configuration changed.

**Lines.** Each line is one complete UTF-8 JSON object ending in a newline, written in a single `write`, so concurrent events never interleave. A full disk or a crash can cut a record short; the next one still starts on a line of its own. The first key is `time`, the event time in RFC 3339 UTC with nanoseconds, for shippers that read the leading timestamp. Keys are flat and dotted, following OpenTelemetry semantic conventions, with ARTEX-only fields under `artex.*`. Every line carries `log.record.uid` (a ULID, for deduplication, since shippers deliver at least once), `artex.seq` (a sequence number per stream that rises by one per record within one `serve` process, identified by `service.instance.id`, so a gap means a lost record), `artex.schema_version` and `artex.stream`. A line is at most 16 KiB: a longer event has its body and string fields cut and carries `artex.truncated: true`. The [audit schema](/docs/audit-schema/) page lists every field by event, links the JSON Schema and fixtures, and sets out what counts as a breaking change. [Field mappings](/docs/integrations/field-mappings/) maps the fields to ECS, Splunk CIM, OCSF, CrowdStrike CPS and Google SecOps UDM.

**Heartbeat.** Every 60 seconds (`ARTEX_AUDIT_HEARTBEAT`) each stream gets an `artex.heartbeat` record with counters since startup: `artex.heartbeat.events_total`, `artex.heartbeat.dropped_total` and `artex.heartbeat.write_errors_total`, plus `artex.heartbeat.uptime_s` and `artex.heartbeat.interval_s`. A stream with no heartbeat for a few intervals means the writer or the shipper is down, not that agents are idle.

**Tool calls.** Every MCP tool call, failed ones included, writes one `artex.tool_call` record to `agent.jsonl` with `gen_ai.operation.name` `execute_tool`, the tool in `gen_ai.tool.name`, Claude Code's tool use id in `gen_ai.tool.call.id` when the client sends one, `artex.tool.mutating` (false for read-only tools), `artex.duration_ns`, `artex.task_id`, `artex.exploration_id`, and `artex.intent_id` when the arguments name one. Arguments are never written in clear: `artex.tool.args_hmac` is a keyed HMAC-SHA256 digest (128 bits, hex) under `audit-hmac.key` in the data directory, so equal arguments correlate within one install and cannot be guessed offline without the key. The MCP session id is hashed the same way into `mcp.session.id`. A caller with a verified `X-Artex-Identity` gets `artex.identity` and `artex.attribution.identity_trust` `verified`; without one the trust is `none`. A failed call is `WARN` with `error.type` `tool_error` (the tool reported an error), `invalid_arguments`, or `_OTHER` (an internal error); the error text is not recorded, since it can echo arguments.

**Stdio session id.** `serve --stdio` reads `CLAUDE_CODE_SESSION_ID`, which Claude Code sets when it spawns the server, and stamps every `artex.tool_call` record with it as `session.id`, with `artex.attribution.session_id_source` `env.CLAUDE_CODE_SESSION_ID` and `artex.attribution.session_id_trust` `reported`. The value is the one the server was spawned with and is never updated: after `/clear` the conversation has a new session id while the records keep the old one, and after `--continue` the records may carry the original session's id. Treat it as the id of the Claude Code process that started the server, not of the current conversation. HTTP transports do not set `session.id` from the environment.

**Target traffic.** With `--proxy`, every exchange the recording proxy records writes an `artex.http` record to `target.jsonl`: `http.request.method`, `url.full`, `url.scheme`, `url.template`, `server.address`, `server.port`, `http.response.status_code`, `http.request.body.size`, `http.response.body.size`, `user_agent.original` when sent, `artex.http.host_header` when the client's `Host` differs from the host of `url.full`, `error.type` (the status code) for a 4xx or 5xx, `artex.registered_domain` for a host name, `artex.duration_ns` and `artex.exchange_id`, which `traffic_get` resolves. `url.full` is the form ARTEX logs URLs in: path segments that look like ids or tokens are templated and query values read `REDACTED`, so the record carries no secret from the URL. WebSocket and SSE exchanges write theirs when the stream starts, without a response size. A CONNECT tunnel that starts with neither TLS nor an HTTP/1 request with a valid header is relayed as raw bytes, and its content is recorded nowhere. It writes an `artex.tunnel` record when the connection closes, with `server.address`, `server.port`, `artex.registered_domain`, `artex.duration_ns` and `artex.tunnel.reason` `raw_bytes`. Tunnel byte counts are not recorded yet. With a [scope policy](#scope-policy) in effect, both kinds carry `artex.in_scope`, `artex.scope_rule` (the rule that matched, absent when none did or the scope is empty), `artex.destination_class` (`target` in scope, `infra` on `ARTEX_EGRESS_ALLOW`, `other` otherwise) and `artex.policy_action` (`flag` when the request raised `scope.out`, otherwise `observe`); a tunnel to an Anthropic host carries none of them. Both kinds carry the client's address in `client.address` (trust `server`, source `proxy_socket`). Traffic with a valid [attribution tag](#attribution-tags) gets the label in `artex.identity`, with `artex.attribution.identity_source` `proxy_tag` and `artex.attribution.identity_trust` `claimed`; a tag whose MAC fails has no `artex.identity`, source `proxy_tag_invalid` and trust `none`; untagged traffic has trust `none`.

With `--socks5`, every TCP stream the [SOCKS5 listener](#socks5-listener) relays writes an `artex.tcp` record to `target.jsonl` when it closes: `server.address`, `server.port`, `artex.registered_domain`, `artex.duration_ns`, `artex.tcp.bytes_sent` and `artex.tcp.bytes_received` (all the bytes relayed, kept or not), `artex.tcp.truncated` when some were not kept, `artex.tcp.stream_id`, the id of the recorded stream, and the same client and attribution fields. A connection whose target cannot be resolved or reached writes one at once, with `error.type` and severity `WARN`. A stream to an Anthropic host is not recorded, and its record goes to `anthropic.jsonl`.

**Anthropic traffic.** With `--proxy`, every exchange with an [Anthropic host](#claude-codes-own-api-traffic) writes an `artex.model_request` record to `anthropic.jsonl` instead of an `artex.http` record to `target.jsonl`: `gen_ai.provider.name` `anthropic`, `gen_ai.operation.name` `chat` for `POST /v1/messages`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.response.id`, `gen_ai.response.finish_reasons`, for a request the model declined the category the API gave in `artex.anthropic.refusal_category`, the token counts `gen_ai.usage.input_tokens` (cached tokens included), `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens` and `gen_ai.usage.cache_creation.input_tokens`, `artex.time_to_first_token_ns` for a streamed response, the HTTP fields of `artex.http`, the `request-id` response header as `artex.anthropic.request_id`, and `artex.exchange_id`, the record's id in the Anthropic store. A W3C `traceparent` on the request sets `trace_id` and `span_id`. The prompt is never written in clear: `artex.prompt.hmac` is a keyed digest of the request's `system` and `messages` under `audit-hmac.key`, so a repeated prompt correlates without being readable. A failed request (a 4xx or 5xx, an `error` event in the stream, or no response) is `WARN` with `error.type`. A passthrough tunnel to an Anthropic host writes its `artex.tunnel` record here too.

**Alerts.** An alert is an `artex.alert` record in the stream of the event that raised it, with the detector in `security_rule.name`, its severity in `artex.alert.severity` and the reason in `body`. Detector alerts are deduplicated on the detector, the identity and its trust (or none) and the registered domain: within an hour of the last record for that key, a repeat only adds to its count, and the next record, written when the hour ends or `serve` stops, carries the count in `artex.alert.count` and the first and last times in `artex.alert.first_seen` and `artex.alert.last_seen`. A repeat at a higher severity is written at once. The alerts below are never deduplicated: each is written in full, as before, and carries the count fields too. See [Alerts](/docs/audit-schema/#alerts) for the fields and how correlation raises severity. The recording proxy writes a `scope.out` alert (severity `warning`, or `notice` for a [near miss](#near-misses), under a key of its own) to `target.jsonl` for each request or CONNECT to a host outside the scope that the [scope policy](#scope-policy) flags or blocks, with the host in `server.address` and `server.port`, the `artex.in_scope`, `artex.destination_class` and `artex.policy_action` (`flag` or `block`) fields, and the client's attribution; it is deduplicated like other detector alerts, so a busy host gives one record an hour with a count, except that an IP address, having no registered domain, is keyed on its `/24` (IPv6 `/64`) and a single-label name on itself, with up to 1024 such keys before the rest share one per identity and policy action; each record counts the distinct hosts of its key in `artex.alert.distinct_hosts` and lists the first five in `artex.alert.sample_hosts`. Two more alerts go to `target.jsonl` with the same fields and deduplication: `dest.exfil` (severity `high`) for a request or connection to a known exfiltration service, and `body.large` (severity `warning`) for an upload over 64 KiB to a host outside the scope, with its size; see [Exfiltration alerts](#exfiltration-alerts). The first request of an engagement to a registered domain in scope writes a `domain.new` alert (severity `info`) there; see [New domains](#new-domains). Each `switch_engagement` call that changes the active engagement writes an `engagement.switch` alert (severity `notice`) to `agent.jsonl`, with the new engagement in `artex.task_id` and `artex.exploration_id`, both and the one `serve` started with in `body`, and the caller's verified `artex.identity` when it has one. An [out-of-band callback](#out-of-band-interactions) that is stored writes an `artex.oob` record there, and one for a name no live engagement minted an `oob.unmatched` alert (severity `notice`). Every `traffic_clear` call writes an `audit.tamper` alert (severity `high`) to `agent.jsonl`, with the host pattern in `artex.traffic.host`, the counts in `artex.traffic.deleted` and `artex.traffic.kept`, plus `artex.traffic.deleted_tcp_streams` when it deleted [SOCKS5](#socks5-listener) streams, and the caller's verified `artex.identity` when it has one; a failed call carries `error.message`. The recording proxy writes an `egress.proxy_refused` alert (severity `high`) to `agent.jsonl` when it refuses a request because its destination is internal to ARTEX: the database, one of the server's own listeners, or a link-local or cloud metadata address ([list](/docs/web-ui/#cloud-metadata-addresses)) outside the scope's IP and CIDR rules, with the destination in `server.address` and `server.port`, the address that decided it in `artex.egress.address`, the reason, `database`, `own_listener` or `link_local`, in `artex.egress.reason`, and the client's attribution as on the proxy's other records (`client.address` and, for a tagged client, `artex.identity` with its trust). It writes at most one a minute for the same reason, address and attribution; the next one counts the refusals since the last in `artex.egress.occurrences`. In `ARTEX_EXEC_EGRESS=scope` mode, an in-scope domain name that resolves to an address internal to the ARTEX host writes one `egress.scope_internal_address` alert (severity `warning`) per name and address, with `artex.egress.reason` `loopback`, `link_local`, `multicast`, `own_address` or `database`, and that address is not allowed directly unless an IP or CIDR rule names it. Also in that mode, an in-scope domain name that resolves to an address outside the addresses it was pinned to and outside the in-scope IPs and CIDRs writes an `egress.scope_dns_moved` alert (severity `warning`) per new address, up to 32 per name, to `agent.jsonl`, with the rule in `artex.scope_rule` and `artex.scope_rule_kind`, the name in `server.address`, the new address in `artex.egress.address`, the pinned ones in `artex.egress.pinned_addresses`, and `artex.egress.action` `proxy_only`, or `allowed` with `ARTEX_EXEC_EGRESS_PIN=off`. The executor egress firewall's checks write `egress.firewall_*` alerts to `agent.jsonl`, with the chain in `artex.egress.chain`, what happened in `artex.egress.details`, and how many times since the last alert of the same kind in `artex.egress.occurrences`: `egress.firewall_restored` (severity `warning`) when something else in its network namespace removed or changed its jump or chain and `serve` put it back, at most one per kind of change a minute; `egress.firewall_contested` (severity `high`) when 5 checks within a minute had to put it back; `egress.firewall_stale_removed` (severity `warning`) when it removed a gone serve's chain; `egress.firewall_unverified` (severity `warning`, with `error.message`) when its rules could not be listed; and `egress.firewall_lost` (severity `high`, with `error.message`) when it could not be put back, or listed three checks in a row, and `serve` stops.

**Rotation.** A file rotates before a write would take it past 100 MiB, and on the first write of a new UTC day. Rotation renames the file, for example `target.jsonl` to `target.jsonl.20261128T100000Z`, and opens a new `target.jsonl`; files are never truncated or copied. Rotated names do not match `*.jsonl`, so a shipper watching that glob does not read a generation twice. The generation just rotated stays uncompressed so a shipper can finish reading it; older generations are gzipped (`target.jsonl.20261128T100000Z.gz`).

**Retention.** At startup and every hour, `serve` deletes each stream's rotated files whose rotation time is older than the stream's retention (`ARTEX_AUDIT_RETENTION`, default `7d`, or `ARTEX_AUDIT_RETENTION_<STREAM>`), then, with a size cap set (`ARTEX_AUDIT_RETENTION_BYTES` or `ARTEX_AUDIT_RETENTION_BYTES_<STREAM>`), the oldest remaining ones while the stream's files, the active one included, are over the cap. The active `.jsonl` file is never deleted, so a stream can stay over a cap smaller than one file until it rotates. Retention `0` keeps rotated files forever. A pass that deletes anything writes an `artex.audit_pruned` record to that stream with `artex.audit_pruned.files`, `artex.audit_pruned.bytes` and `artex.audit_pruned.oldest_kept`, the time of the oldest record still on disk, so a gap in an archive is explained rather than silent. Retention covers only ARTEX's local files: a log shipper, SIEM or other backend that receives the records applies its own retention, and records it already holds are unaffected. No MCP tool can change retention or delete audit files.

The same record, with `artex.audit_pruned.store`, reports what [traffic retention](#traffic-retention) and `traffic purge` deleted.

**Permissions.** The directory is created `0750` and the files `0640`, owned by the user `serve` runs as and that user's primary group (`root` in the Docker image). A sidecar shipper reads them as the same user or as a member of that group. A data directory ARTEX created is `0711`, so a group member can reach `<data>/audit` by its path; under a data directory that is `0700`, set `--audit-dir` outside it.

**Backfill.** Several backends reject events older than a limit, for example about 18 hours for Datadog, about 72 hours for Dynatrace and about 14 days for CloudWatch Logs. After a long shipper outage, lines older than that stay only in the files.

## Server log

`serve` writes its own log to stderr: startup, settings, warnings and errors. It is for operating ARTEX and is not the [audit log](#audit-log): it has no schema, nothing numbers its lines, and messages can change between versions. Alert on audit records, not on this log.

In either format, URLs in the lines of the proxy library, go-mitmproxy, lose their credentials, query values and token-like path segments. An error can still quote what a target sent, such as a malformed response header.

`--log-format json` (or `ARTEX_LOG_FORMAT=json`) writes each line as one JSON object with `time`, `level` (`DEBUG`, `INFO`, `WARN` or `ERROR`), `msg` and the line's own fields. Every line also carries `service.name`, `service.namespace`, `service.version`, `service.instance.id` and, when set, `deployment.environment`, with the values the audit records of the same process have, so a backend can join the two. In this format:

- The startup banner is one line with the web UI's URL, without the setup token. Run `artex-cc web-info --data DIR` for the token, in Docker `docker compose exec artex artex-cc web-info --data /app/data`.
- The lines of the proxy library, go-mitmproxy, are JSON too.
- Durations are in nanoseconds.
- An invalid setting that stops `serve` before logging starts, a Go crash dump, and the Docker image's entrypoint lines (they start with `[artex]`) are still plain text, so let your shipper pass a line that is not JSON.

## Claude accounts

By default every web UI chat conversation runs `claude` with the server's own environment and login: `~/.claude` of the user `serve` runs as (the host's, mounted into the Docker image), or whatever `ANTHROPIC_API_KEY` or other credential variable `serve` has. That built-in account is called `host`. A Claude account is a named alternative a conversation can choose when it starts, so different conversations can bill different subscriptions or Console organizations.

Each account is a directory under `<data>/claude-accounts/<id>/`, created 0700 by ARTEX, since the claude CLI does not restrict the directories it writes. It is the conversation's `CLAUDE_CONFIG_DIR`, so the account's login, settings and transcripts stay there, and `ANTHROPIC_CONFIG_DIR` points at its `anthropic/` subdirectory, so Anthropic profiles are kept per account too. ARTEX adds `artex-account.json` (0600, metadata only) and, for an API key account, `artex-api-key` (0600).

There are two kinds:

- **login**: a Claude subscription, SSO or Console login, done by the real `claude auth login`, from the [web UI](#sign-in-from-the-web-ui) or in your terminal. ARTEX never sees, relays or stores the login code or token: the sign-in completes in Anthropic's own flow and returns to the unmodified `claude` binary, since Anthropic's terms do not allow a third party to collect or intermediate Claude.ai credentials.
- **api_key**: a Console API key, added in the web UI or with `--api-key`. It is stored encrypted with `ARTEX_CREDENTIAL_KEY` when that is set, and in plaintext otherwise, as [stored credentials](#credential-encryption) are. A key stored encrypted cannot be used once the key that encrypted it is gone; to change that key, [rotate it](#rotating-the-key).

```sh
artex-cc claude-account add "Work Max" --data ./pentest             # sign in to a Claude subscription
artex-cc claude-account add "Team" --sso --email me@example.com --data ./pentest
artex-cc claude-account add "Console" --console --data ./pentest     # Console login, API billing
artex-cc claude-account add "CI key" --api-key --data ./pentest < key.txt   # or type it at the hidden prompt
artex-cc claude-account list --data ./pentest
artex-cc claude-account status [ID] --data ./pentest
artex-cc claude-account remove ID --data ./pentest
```

In Docker, run it in the `artex` container, with a terminal attached: `docker compose exec -it artex artex-cc claude-account add "Work Max" --data /app/data` (`podman compose exec` under Podman). Open the address `claude` prints in any browser, approve, and paste the code back into the terminal. To sign in without pasting a code, use the [`claude-login` service](#the-claude-login-service): `docker compose exec -it claude-login artex-cc claude-account add "Work Max" --callback-relay --data /app/data`. `--callback-relay` prints the full sign-in address once `claude` is listening and forwards the callback to it, as described below; open the address in a browser on the Docker host, or on a computer that [forwards the callback ports](#sign-in-from-another-computer) to it.

`add` makes the account directory, then runs `claude auth login` (with `--console`, `--sso` and `--email` passed on) with `CLAUDE_CONFIG_DIR` set to it, attached to your terminal. It runs the binary `--claude-bin` or `ARTEX_CLAUDE_BIN` names, as `serve` does, without the credential variables listed below and without the proxy variables, so the login never goes through the recording proxy. When the login fails, is interrupted, or `claude auth status` reports no login afterwards, the directory is removed. The id comes from the label (`Work Max` becomes `work-max`, with a number added when taken). `status` runs `claude auth status --json` for one account or all and records what it reports: the method, email, organization and subscription. It does not check a key or token with Anthropic, so a revoked credential still reads as logged in until a conversation fails. `remove` runs `claude auth logout` for a login account, which also clears a macOS Keychain entry, then deletes the directory. It refuses an account that LLM settings name as the default, or that a conversation stored as running uses; `list --json` prints the metadata.

### Sign in from the web UI

**Settings**, **Claude accounts**, **Add a login account** takes a label, the account type (Claude subscription, Anthropic Console or SSO) and an optional email to fill in on the sign-in page. **Sign in** opens a new tab at once, so the browser does not block it, and starts `claude auth login` (with `--claudeai`, `--console` or `--sso`, and `--email`) into a new account directory, as `claude-account add` does: the same variables are dropped and the proxy variables are left out. `BROWSER` is a script in a private temporary directory that hands the sign-in address to ARTEX, which points the tab at it and shows it as a link too. The address carries the sign-in's `state` and PKCE challenge, not a credential; it is returned only to the logged-in web UI, kept only while the sign-in waits, and never logged. After you approve, Anthropic's page sends the browser to `http://localhost:<port>/callback`, where `claude` listens, and `claude` exchanges the code itself. ARTEX never reads `claude`'s output. The tab shows a countdown and a **Cancel** button; the account appears in the list when `claude` exits and `claude auth status` reports the login.

One sign-in runs at a time, for at most 5 minutes. Cancel, the time limit and a failed sign-in kill `claude` with its process group and remove the account directory. The server's log (in Docker, the `claude-login` container's output) gets a line when a sign-in starts and one when it ends, with the account id and the outcome, never the address.

The callback goes to `localhost`, so the browser must run on the machine where `claude` listens:

- **Native `serve`**: `claude` runs in the server's process, so use a browser on the machine that runs ARTEX.
- **Docker**: the sign-in runs in the `claude-login` service, below, and the callback ports are published on the Docker host's `127.0.0.1`, so use a browser on the Docker host. Without the service the tab says how to turn it on.
- **Windows**: not available; use the CLI.

`claude` checks the callback's `state` against the one it generated, so a stray or forged request to the port makes it fail the sign-in but cannot complete it with another code.

#### Sign in from another computer

When the web UI is not opened on `localhost` or another loopback address, the tab shows the commands below that apply, before you start. If you reach the web UI through an SSH tunnel to it, the browser is on `localhost` and the tab does not show them, but they work the same. An API key account needs none of them.

**Paste a code in a terminal.** This needs neither forwarding nor the `claude-login` service. Run `claude-account add` without `--callback-relay` on the machine that runs ARTEX, as the user `serve` runs as and with the full path of its data directory, as the tab shows it. In Docker, run it in the directory of `docker-compose.yml`:

```sh
docker compose exec -it artex artex-cc claude-account add "Work Max" --data /app/data
```

Open the address `claude` prints in any browser, approve, and paste the code back into the terminal. In the Docker image, this failed with Claude Code 2.1.333 and 2.1.337, with `Couldn't log in:` and no reason after it ([#618](https://github.com/SREsAreHumanToo/ARTEX-CC/issues/618)). It works with 2.1.354, so rebuild an image that has one of the older versions.

**Forward the callback ports (Docker, with the `claude-login` service).** Run this on the computer with the browser, and keep the SSH session open until the sign-in is done:

```sh
ssh -L 54545:127.0.0.1:54545 -L 54546:127.0.0.1:54546 -L 54547:127.0.0.1:54547 -L 54548:127.0.0.1:54548 -L 54549:127.0.0.1:54549 -L 54550:127.0.0.1:54550 -L 54551:127.0.0.1:54551 -L 54552:127.0.0.1:54552 -L 54553:127.0.0.1:54553 -L 54554:127.0.0.1:54554 USER@DOCKER_HOST
```

Replace `USER@DOCKER_HOST` with your SSH login on the machine that runs Docker. That may not be the host in the web UI's address, for example behind a reverse proxy. Then press **Sign in**. The command covers all ten ports because `claude` can pick another one for each sign-in.

**Forward the port (native `serve`).** `claude` picks a free port when the sign-in starts, so forward the one the tab shows then (`ssh -L 43117:127.0.0.1:43117 USER@ARTEX_HOST`) and reload the page that failed to load, within the 5 minutes.

### The claude-login service

`claude auth login` listens for its callback on `127.0.0.1` of its own container, on a port the kernel picks, and no setting changes either. The `claude-login` compose service gets the callback there. It runs `artex-cc claude-login-server` from the same image as `artex`, with the `data` volume, and:

- narrows the kernel's local port range in its own network namespace to 54545-54554 (`net.ipv4.ip_local_port_range`), so the port `claude` picks is one of them, and publishes those ports on the Docker host's `127.0.0.1`;
- relays the port `claude` picked from the container's own address to `claude`'s loopback listener while the sign-in waits, copying bytes without reading them;
- serves the sign-in API to the `artex` service on a Unix socket in the data directory, `<data>/claude-login.sock`, and on no network port. `serve` never looks the service up by name: Docker passes a name that no running container has to the DNS servers of the host's network, where someone else could answer for it. The socket is root-owned and 0600, so chat agents' commands, which run as executor users, cannot connect to it, and each request carries a bearer token from `<data>/claude-login-token`, generated by whichever of the two starts first.

`serve` and the web UI open a sign-in page only at an `https` address of Anthropic's sign-in hosts: `claude.com`, `claude.ai`, `platform.claude.com`, `console.anthropic.com` and `claude.fedstart.com`.

It is off by default. Turn it on with a line in `.env` next to `docker-compose.yml`, so every `docker compose` command, `down` included, covers it:

```sh
COMPOSE_PROFILES=login
```

then `docker compose up -d`. It uses the image the `artex` service builds and never pulls one, so `docker compose up --build` rebuilds both. The two containers must run on the same host and share the data volume. A bind mount from a macOS or Windows host does not carry sockets, so keep the named volume there. On a host with SELinux, start the stack with the [SELinux overlay](/docs/troubleshooting/#permission-denied-on-rootclaude-under-selinux): without it, `artex` may not connect to the service's socket.

Its own outgoing connections and DNS lookups take their local ports from the same ten. Linux shares a local port among connections to different destinations, and a sign-in needs one listening port plus a few short connections to Anthropic, so one sign-in at a time fits. Docker's embedded DNS resolver binds one of the ten on `127.0.0.11` when the container starts, and each relayed callback holds a loopback port in `TIME-WAIT` for 60 seconds. If all ten were busy, `claude` could not listen and the sign-in would fail; it runs nothing else, which is why it is a separate container rather than a setting on `artex`, whose proxy and executors need many ports. A connection to a published port while no sign-in waits is closed at once.

When a conversation uses an account, the runner drops these variables from the environment `claude` inherits from `serve`, then sets the account's `CLAUDE_CONFIG_DIR` and `ANTHROPIC_CONFIG_DIR` and, for an API key account, `ANTHROPIC_API_KEY`: `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CONFIG_DIR`, `CLAUDE_SECURESTORAGE_CONFIG_DIR`, `CLAUDE_CODE_SIMPLE`, every `CLAUDE_CODE_USE_*` provider switch, `ANTHROPIC_PROFILE`, `ANTHROPIC_CONFIG_DIR`, `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_IDENTITY_TOKEN`, `ANTHROPIC_IDENTITY_TOKEN_FILE`, `ANTHROPIC_SERVICE_ACCOUNT_ID`, `ANTHROPIC_WORKSPACE_ID`, `ANTHROPIC_SCOPE`, `ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS`. The last two go because a base URL set for the server's own credentials points at a gateway or proxy, which would otherwise receive the account's login token or key; an account always talks to Anthropic directly. A `host` conversation keeps the environment exactly as before. None of these variables reach chat agents' commands where they run as executor users, whose environment is rebuilt from an allowlist.

Limits:

- A conversation's account is fixed once its session has started, since `claude` keeps the transcript in the account's directory and `--resume` finds nothing under another account. Start a new conversation to switch.
- [Wrap-up](/docs/hands-free/#wrap-up) still reads usage across the whole engagement: one account's five-hour limit winds down conversations on every account, and the spend budget covers them all.
- Without the executor privilege drop (`serve` as root on Linux, as in Docker), chat agents' commands and `capture_command_output` run as the server's user and can read every account's directory, key and login. Accounts then separate billing, not secrets, as the host login does today.
- With `ARTEX_CHAT_USER_CONFIG=1`, a conversation on an account loads the user settings in that account's directory, not the server user's `~/.claude`.

## Credential encryption

Set `ARTEX_CREDENTIAL_KEY` to a hex-encoded 32-byte key to encrypt stored credential passwords, and the logins recorded on assets (`auth`), with AES-256-GCM:

```sh
export ARTEX_CREDENTIAL_KEY=$(openssl rand -hex 32)
```

Without it, credentials are stored in plaintext and the server logs a warning at startup. Keep the key somewhere durable: credentials encrypted with a lost key cannot be recovered. A credential whose password cannot be decrypted is still listed, with a `password_error` in place of the password, and is exported the same way. An asset with logins that cannot be decrypted has an `auth_error`. The same key encrypts the API keys of [Claude accounts](#claude-accounts); `claude-account add` reads it from its own environment, so give it the same value as `serve`.

If the server exits with `invalid credential key`, the variable is set but is not valid hex or not 32 bytes. Unset it to skip encryption, or generate a new one with the command above.

An encrypted value is bound to where it is stored: a password to its engagement, domain and username, an asset's login to the asset, an API key to its account. Copied anywhere else, by someone who can write to the database or the data directory, it does not decrypt. It also carries a key id, 16 hex digits derived from the key with HMAC-SHA256, which tells keys apart and does not help to find one.

ARTEX 0.15.1 and earlier kept asset logins in plaintext, also with a key set. The first start with a key encrypts them all.

ARTEX 0.14.2 and earlier encrypted values without binding them. Those still decrypt, wherever they are, and are rewritten when the credential is next saved or by `credentials rekey`, never by reading them.

### Rotating the key

`artex-cc credentials rekey` encrypts every stored password, every asset login, and every Claude account API key in the data directory, with the current `ARTEX_CREDENTIAL_KEY`. That covers values encrypted with `ARTEX_CREDENTIAL_KEY_PREVIOUS`, values from 0.14.2 and earlier, and plaintext saved while no key was set. Use it to change the key, and to encrypt what is already stored after setting a key for the first time (leave out `ARTEX_CREDENTIAL_KEY_PREVIOUS` then).

1. Back up the database and the data directory.
2. Generate a new key with `openssl rand -hex 32`, one no other ARTEX version has used. Set `ARTEX_CREDENTIAL_KEY` to it and `ARTEX_CREDENTIAL_KEY_PREVIOUS` to the old key, everywhere the old key is set: each `serve` that uses this database, and the shell where you run `claude-account`.
3. Restart every `serve`. Each now reads values under both keys and saves under the new one. A `serve` left on the old key alone cannot read what the next step re-encrypts, so it cannot [mask](#credential-masking) it either, and keeps saving under the old key.
4. In a shell with the same two variables, see what will change, then do it. `serve` can keep running:

   ```sh
   artex-cc credentials rekey --data ./pentest --dry-run
   artex-cc credentials rekey --data ./pentest
   ```

   `--data` is the data directory of `serve`, where the API keys are. If several data directories share the key, run it for each, or the API keys in the others stay under the old key. It connects to `--pg` or `ARTEX_PG`; connect to PostgreSQL directly, since a pooler in transaction mode defeats the lock that keeps two runs apart.

   The first dry run must count the values you have encrypted on the `encrypted with ARTEX_CREDENTIAL_KEY_PREVIOUS` line. If it counts none there, stop: the two variables are swapped in this shell, and going on would encrypt everything with the old key.
5. Run it with `--dry-run` once more, for each data directory. Check that the path it prints is the `claude-accounts` directory of `serve` and that the API KEYS column adds up to the API key accounts you have: with a wrong `--data` it finds none and the column is all zeros. When that is right and only the `encrypted with ARTEX_CREDENTIAL_KEY` line has anything but zeros, unset `ARTEX_CREDENTIAL_KEY_PREVIOUS` and restart every `serve`.

In Docker, put the variables in `.env` next to `docker-compose.yml`:

```sh
ARTEX_CREDENTIAL_KEY=<new key>
ARTEX_CREDENTIAL_KEY_PREVIOUS=<old key>
```

```sh
docker compose up -d
docker compose exec artex artex-cc credentials rekey --data /app/data --dry-run
docker compose exec artex artex-cc credentials rekey --data /app/data
docker compose exec artex artex-cc credentials rekey --data /app/data --dry-run
```

Check the first output as in step 4 and the last one as in step 5, then remove the `ARTEX_CREDENTIAL_KEY_PREVIOUS` line and run `docker compose up -d` again.

Each value is replaced on its own, so an interrupted run loses nothing: run it again with the same keys. Only one run at a time works on a database; a second is refused, except with `--dry-run`. A value it cannot re-encrypt is left as it is and listed with the reason, never with the value, and the command exits with status 1:

- **It is encrypted with another key, or damaged.** Set the key that encrypted it as the previous one, or save the password again with `save_task_credential`. For an API key, remove the account and add it again. A password saved without a key by 0.14.2 or earlier that looks exactly like an encrypted value (`enc:` and at least 58 hex digits) is listed here too, since nothing stored tells the two apart. So is one that looks like a value in the new format that was cut short or altered: `enc:v2:` followed by up to 16 hex digits and nothing else, by 16 hex digits and a colon, or by anything holding 58 hex digits in a row.
- **It was encrypted for another place, or damaged.** Someone moved or changed it in the database or the data directory.
- **The same encrypted value is stored in another place too.** One of them is a copy, which can only be a value from 0.14.2 or earlier. Get rid of the copy first: save the password that belongs there over it, or remove the Claude account that holds it. Then run the command again, which re-encrypts the original. Do not save over the original first: the copy would then be the only one left, and the next run would accept it where it is. If you cannot tell which is the copy, replace both. Only the database and the data directory given are compared, so a copy of an API key from another data directory is not noticed.

Changing the key is also what ends support for the old, unbound format. Once `ARTEX_CREDENTIAL_KEY_PREVIOUS` is unset, a value encrypted by 0.14.2 or earlier, for example from an old backup, no longer decrypts anywhere. Re-encrypting with the same key converts what is stored, but such a leftover value would still decrypt if someone put it in the database. Backups made before the rotation still need the old key.

ARTEX 0.14.2 and earlier cannot read the new format, and refuse to start on a database a later version has migrated. To go back, restore the backups of the database and the data directory from before the upgrade, with the key they used.

### Credential masking

With `ARTEX_MCP_MASK_CREDENTIALS=1`, MCP tool results and the `artex://engagement` resource mask the current engagement's stored passwords before an agent sees them, and a call that names another engagement in `task_id`, such as `export_engagement`, that engagement's too, since a tool result becomes model context, lands in transcripts and travels to the Anthropic API. It is off by default, because agents use stored accounts for authenticated testing.

- Each stored password is replaced with `[REDACTED:credential]` wherever its literal text appears as a whole token in a tool result, errors and JSON object keys included: captured traffic, command output, findings, notes and the rest. A token boundary is any character other than a letter, digit or `_` (Chinese, Japanese, Korean, Thai, Lao, Khmer and Burmese letters count as boundaries, since that text has no spaces between words), or the end of a percent escape (`%3D`) or backslash escape (`\n`, `\u0022`) just before it, so `pw=Secret123!` and `%22Secret123!%22` are masked but `x_Secret123!` is not. In a tool result that is JSON, when two keys of one object would come out the same, the later ones are numbered, as in `[REDACTED:credential] (2)`. Keys in JSON held as text inside a result, such as a fact or a `response_body`, are masked but not numbered, so two of them can come out the same.
- The forms a password takes inside a JSON string, with `"`, `\`, `&`, `<` and `>` escaped, `/` written as it is or as `\/`, and non-ASCII characters written as they are or as `\u` escapes, are matched too, so JSON embedded in a text result or a JSON-encoded traffic body is covered. Other encodings, such as base64 or percent-encoding, are not matched yet.
- Which passwords are masked in free text depends on length: under 8 characters, never; 8 to 11 characters, only when they mix at least three of lowercase letters, uppercase letters, digits and other characters; 12 or more, always. So passwords such as `admin`, `changeme` or `admin123` do not mask ordinary words and paths.
- Where a tool cuts a text short (`... [truncated`, `…`), the start of a stored password right before the cut is masked too, as at the end of a compressed response that `traffic_get` decodes only up to its first 4 MiB. Where a tool returns a page of a longer text, a stored password that lies across an edge of the page is masked as well, wherever an agent has the page start: in `traffic_blob`, in `traffic_get` for a TCP stream and for a page of an exchange's response, and in the 500-byte preview of `capture_command_output`. `length` and the offsets still count the original: bytes in `traffic_blob`, a TCP stream and `capture_command_output`, characters of the response as shown, decoded when compressed, in `traffic_get` for an exchange.
- `list_task_credentials`, `save_task_credential` and the `password` of each credential record in `export_engagement` are never masked, so agents can still hand accounts to each other.
- A password that cannot be decrypted (a wrong or missing `ARTEX_CREDENTIAL_KEY`, or a value moved from another credential) is not masked, and `serve` logs a warning once. If the passwords cannot be listed at all, the tool result is replaced with an error starting `[redaction-skipped]`, and reading the resource fails with one.

Each tool call reads the stored passwords and scans its result for them, which adds noticeable time only to results of several megabytes. When the client ends the request, the scan stops and the result is withheld.

## Recording proxy

When `--proxy` is set, ARTEX starts a recording MITM proxy on the given address. Configure your HTTP client, browser or scanner to use it, and the proxy captures every request and response for the [traffic tools](/docs/tools/traffic/): search, inspection, replay, HAR export and binding to findings.

A bare `:8788` listens on `127.0.0.1` only. To accept clients from other machines or containers, give an explicit address such as `0.0.0.0:8788` and set `ARTEX_PROXY_AUTH=user:password`; `serve` refuses to start without it. Clients on loopback are still admitted without credentials. Others get `407 Proxy Authentication Required` until they send the credentials, for example `curl --proxy http://user:password@proxy-host:8788`. The proxy removes `Proxy-Authorization` before forwarding, so it is neither sent to the target nor recorded.

### Connection limits

The proxy closes a client connection that keeps it waiting, whether or not the client is allowed in:

- Request headers must be complete within 10 seconds and at most 256 KiB; a larger request gets `431` from the proxy and does not reach the target. The size also applies to requests inside intercepted HTTPS tunnels, and both to the first request of a tunnel that carries plain HTTP.
- A request body may pause for 30 seconds in all and earns that time back at 1 KiB per second, inside intercepted tunnels too. The proxy buffers up to 5 MiB of a body before it sends it on, which takes about 10 MiB of memory.
- A connection without a request closes after two minutes, unless it is a tunnel.
- A connection closes when the client takes none of the data waiting for it for four minutes, inside tunnels too. Over HTTP/2 that counts for each answer, and one that runs out of time closes the whole connection. For everything but HTTP/2 this needs Linux; macOS and Windows have no such limit. Until then a large download that is not read holds about 13 MiB. A transfer survives a link that is down for up to about a minute and a half; a longer outage can end it. The same limit ends the connection of a client that vanished.

A CONNECT tunnel may stay idle for as long as the client likes, takes about 40 KiB while it is, and up to 256 KiB more when a client leaves request headers unfinished in it. A download may take as long as it needs. In practice the client has to read at least about 1 KiB per second, or about 10 KiB per second after it read much faster before. The number of connections is not limited, and one HTTP/2 connection can carry 100 requests at once.

These limits do not cover every case. The proxy keeps a request body until the target has answered, and an answer of up to 5 MiB until it is complete, however long either takes and at about 10 MiB each, so a target whose page is opened in a browser behind the proxy, or a client that controls a target, can still use up its memory with exchanges that never complete. By default the proxy admits every local client. Answers of up to 4 KiB over HTTP/2 have no time limit either. Restarting `serve` frees the memory.

### Attribution tags

A client can tag its traffic with a label by sending it as the user of its proxy credentials, with a MAC of the label as the password. Get a tagged proxy URL with:

```sh
artex-cc identity proxy-tag --data ./pentest --proxy 127.0.0.1:8788 ops/alice
# http://ops%2Falice:<mac>@127.0.0.1:8788
```

Labels follow identity names (`^[a-z0-9][a-z0-9._/-]{0,63}$`); `chat/`, `eval/` and `artex/` are reserved for ARTEX's own clients. The MAC is HMAC-SHA256 under `proxy-tag.key` in the data directory, created on first use; delete the file and restart `serve` to invalidate every tag. ARTEX's own clients carry tags too: `chat/<conversation id>` for a web UI chat conversation's `claude` and its `Bash` commands, `artex/exec` for `capture_command_output`, `artex/plugin` for plugins and `artex/replay` for `traffic_replay`.

A CONNECT's tag covers every request inside its tunnel; plain HTTP is tagged per request. Each exchange records the label, whether its MAC verified, and the client's address, which `traffic_search`, `traffic_get` and the web UI traffic page show and filter on. A tag whose MAC fails is kept on the exchange as invalid.

A tag is a claimed label. The process that sends it holds the credential and can strip, change or replay it, so a valid MAC says ARTEX minted the tag, not that this client sent it. Use tags to sort and triage traffic, not as proof of who sent it. Untagged traffic is recorded as untagged. Set `ARTEX_PROXY_REQUIRE_TAG=1` to refuse it with `407` instead, which turns a client that silently lost its tag into a visible failure. With it on, a CLI Claude Code session or any other tool needs a tagged proxy URL from `identity proxy-tag`.

A valid tag also decides whose intent claims the traffic renews. Untagged traffic to an asset an intent is anchored to renews claims only while a single holder works that host; tagged traffic renews the claims of the identity with the tag's label (and its `owner` subdivisions), even on a host other holders work on, and no one else's. A web UI chat's `Bash` commands, and its `claude` with `ARTEX_AGENT_PROXY` on, carry its identity, `chat/<id>`; for a CLI agent, issue its proxy tag under its `X-Artex-Identity` name, one per agent rather than one shared URL in `~/.claude/settings.json`, since traffic tagged with an identity that holds claims renews no other holder's. `capture_command_output`, plugin and replay traffic carries ARTEX's own `artex/` tags and, like a tag whose identity holds no live claims, is treated as untagged. Since a tag is claimed, a client using another's tag can keep that holder's claims alive, never more than one lease past when they would have expired.

For a proxy beyond loopback, tags and `ARTEX_PROXY_AUTH` share the one `Proxy-Authorization` header: the label stays the user and the `ARTEX_PROXY_AUTH` password follows the MAC after a dot, as `http://ops%2Falice:<mac>.<password>@proxy-host:8788`. `identity proxy-tag` adds it when `--proxy` is not loopback, and exits with an error when `ARTEX_PROXY_AUTH` is not set in its environment. The plain `user:password` pair is still accepted as untagged traffic, unless `ARTEX_PROXY_REQUIRE_TAG` is on. Admission still depends on the password alone: a tag never admits a client beyond loopback on its own.

### Pacing

By default the proxy forwards requests as fast as the client sends them, so one `ffuf` run or a tight `curl` loop can trip a target's rate limits or a bug bounty program's request cap. Set `ARTEX_NOISE_PROFILE` to pace traffic per host:

| Profile | Requests/s per host | Burst | `enrich_*` in flight per host | `enrich_*` in flight across hosts | `enrich_*` retries |
|---|---|---|---|---|---|
| `quiet` | 2 | 4 | 1 | 8 | 3 |
| `balanced` | 5 | 10 | 2 | 16 | 3 |
| `aggressive` | 20 | 40 | 4 | 32 | 2 |

Every request through the proxy waits for its host's budget, with a little jitter: each request inside an HTTPS tunnel and each plain-HTTP request. That covers chat agents' shell commands, which route through the proxy, and `traffic_replay`. Requests to one server share its budget whatever their `Host` headers say. The proxy applies the rate and jitter only: it does not limit how many requests are in flight or retry `429` and `503`. A request waits at most 30 seconds. When a host's queue is longer than that, the request is held for the full 30 seconds and then goes out unpaced without using the host's budget, and the proxy logs it. The `enrich_*` HTTP probe is paced the same way and is also limited to the in-flight counts in the table, per host and across all hosts. It backs off on `429` and `503`, and retries a bodiless `GET`, `HEAD` or `OPTIONS` after a `429` or `503`, up to the count in the table; a bot-mitigation challenge or a `Retry-After` longer than the profile's backoff cap is not retried. Spellings of one host share its budget: case, a trailing dot, IDNA, IPv4-mapped IPv6 and default ports. Each minute the log shows the requests per host that were paced.

A [SOCKS5](#socks5-listener) connection waits for its host's budget once, since its requests are not visible, and shares it with HTTPS to that host when its port is 443. Pacing does not apply to traffic that bypasses the proxy and the SOCKS5 listener, such as raw `nmap` scans or a command that clears the proxy variables.

### WebSockets and event streams

A WebSocket or an event stream (SSE) is recorded as one exchange with its messages or events, which `traffic_messages` reads. The proxy passes each on as it arrives and keeps none in memory once it is recorded, so a stream can stay open for hours. An event stream waits for its recording only while more than 1 MiB of it is still to be recorded. Its record can therefore trail the client by a moment. When `serve` stops, event streams that are still open are ended up to 2 seconds before `--timeout` runs out, so that what their clients got can be recorded. What does not fit in that time is counted in a warning in the log and, as past the limits below, in the stream's `meta` row; while another process keeps the store locked, only in the log. For each stream it records:

- up to 1 MiB of a message or an event's data, and up to 1 KiB each of an event's name and id. A longer one is marked `truncated`, and `size` is the full size of the data.
- up to 10,000 messages and 32 MiB in all, names and ids included. What comes later is still passed on, and a `meta` row at the end counts the messages and bytes that were not recorded.
- what an event stream carries that is part of no event, such as comments, unknown fields, a name or id that a later one replaces, or a page that is only labeled `text/event-stream`, as messages without an event name, in pieces of about 64 KiB. They count toward the limits above. Only empty lines and empty comments are left out.

A WebSocket upgrade that the target refuses is not recorded, and the client gets no answer: the connection closes. The scope policy and the alerts still apply to the request.

A WebSocket message has to be complete before the proxy can pass it on, so its size is limited, for `ws://` and `wss://` and in both directions. The proxy closes the WebSocket when a message takes more than 32 MiB on the connection, framing and TLS included. When the messages of all WebSockets that are not passed on yet take more than 64 MiB together, it closes the WebSocket that holds the most, of the site that holds the most: a registered domain with all its subdomains, an IPv4 address or an IPv6 /64. Many separate addresses or domains can together still fill the total, which then cuts off larger messages from other hosts, of 512 KiB in a test with 240 addresses. It logs a warning that names the host and the limit, and the `meta` row counts the message. Both sides then see close code 1000, the one for a normal end, or no close code at all, so only the log and the record tell that a message was lost. Pings and pongs count as well until the next message: a side that sends more than 32 MiB of them without one is closed too. An event stream has no such limit.

The target has 30 seconds to complete a TLS handshake or a WebSocket upgrade, both together for `wss://`. Past that the proxy closes the connections and logs a warning that names the host. How long a response takes after the handshake, or a WebSocket stays idle, is not limited, and neither is a tunnel that carries something other than TLS or HTTP, such as `ssh`.

### Traffic retention

Recorded traffic is kept forever unless `ARTEX_TRAFFIC_RETENTION` is set. With it, `serve --proxy` deletes older traffic at startup and every hour. A `serve` without `--proxy` deletes none; [`traffic purge`](#traffic-purge-flags) does so by hand.

**What is deleted.**

- Exchanges older than the limit, with their bodies. A WebSocket or SSE exchange is as old as its last message.
- Raw TCP streams that closed before the limit.
- Files of the Anthropic store, one per UTC day, once the whole day is older than the limit. A record can therefore outlive the limit by up to a day. `ARTEX_TRAFFIC_RETENTION_ANTHROPIC` sets a limit of its own, and `0` there keeps them.

**What is kept,** whatever its age, in every engagement of the database:

- Exchanges and raw TCP streams bound to a finding in any role, dismissed and merged findings included.
- Exchanges a fact was verified against with `bind_fact_traffic`, which covers the goals those facts prove.
- Exchanges and raw TCP streams whose id appears in a coverage entry or its history, in a finding's text or the note of its binding, in a graph node (facts, intents, hints and goals), in a target change's note or backup, in a credential's note, in the reason of a scope entry, or in an engagement constraint.
- WebSocket and SSE exchanges still open in this `serve`.

An id that appears only in the activity log, the audit log, an asset's extra fields or a saved evidence file does not count: bind the exchange to a finding or a fact, or the stream to a finding, to keep it.

`traffic_clear` keeps the same exchanges and raw TCP streams, open WebSocket and SSE exchanges excepted. An exchange or raw TCP stream bound while a prune runs is kept. If the bind comes too late it fails and says that the id was not found, and if another process holds the store for more than five seconds it fails and says to try again; a bind that succeeds never names something deleted.

Nothing is deleted when the database cannot be read or is not the one this traffic belongs to, since what is cited is then unknown: `serve` logs `traffic retention deleted nothing` and tries again an hour later, and `traffic purge` exits 1.

**Which database.** Every database has a random id. `serve --proxy` writes the id and name of its database to `<data>/traffic/database-id` the first time it runs there with a database that holds the engagement of `.artex.json`. From then on, retention and `traffic purge` refuse any other database and name both. A data directory without that file, because it was last used by an earlier version or was never set up with `init`, is refused too: start `serve --proxy` on it once. If the directory already holds traffic, that run logs a warning naming the database it recorded and deletes nothing, and neither does another `serve` started beside it. Check the name before you start `serve` again or run `traffic purge`: from the next start on, retention deletes what that database does not cite. If it is the wrong one, stop `serve`, delete the file and start again with the right database. `traffic_clear` refuses another database than the recorded one too, and works as before where none is recorded. Several data directories may share a database.

- A dump and restore keeps the id, so a database moved to another server or name still matches. So does a copy, such as one made with `createdb -T`: a purge against the wrong copy is not refused, and deletes traffic that only the other copy cites. Give a copy that is to live on its own a new id with `UPDATE database_id SET id = gen_random_uuid();`, run in the copy.
- An older backup of the right database has the same id and cannot be told from it. After restoring one, turn retention off until the missing findings are back: traffic that only newer findings cite would be deleted.
- To use a data directory with a new database on purpose, stop `serve`, delete `<data>/traffic/database-id`, run `artex-cc init` with the new database and start `serve --proxy`. Traffic that only the old database cites is no longer kept.

A pass that deletes anything writes an `artex.audit_pruned` record with the counts to `target.jsonl`, and one to `anthropic.jsonl` for the Anthropic store. Freed space goes back to the filesystem in the background. A traffic index created by an early version cannot shrink; `serve` warns about it at startup, and the space is reused.

### SOCKS5 listener

`--socks5 ADDR` (or `ARTEX_SOCKS5`) starts a SOCKS5 listener beside the recording proxy for TCP that is not HTTP: `ssh`, database clients, `nc`, or anything `proxychains` wraps. It relays CONNECT only; UDP ASSOCIATE and BIND are answered with "command not supported". Each stream is recorded in the traffic index with its host, port, timing, byte counts and attribution, and up to 4 MiB of each direction, past which the bytes are still relayed and counted but not kept and the stream is marked truncated. The first 8 KiB of each direction stay in the index and the rest goes to the blob store. A stream is recorded, with its [`artex.tcp`](#audit-log) record, when it closes; one with no bytes moving either way for 10 minutes is closed, as is one where nothing has moved for 30 seconds after either side closed. The listener relays up to 64 streams at a time. Past that a connection in scope waits up to 30 seconds for one to end, with up to 256 waiting. One turned away gets "general failure", which says nothing about its port; the server log counts them (`socks5 connections rejected`), so if you see that line, run the scan again with less parallelism. While bytes move, a stream renews its host's intent claims at most once a minute, as proxied requests do (see [attribution tags](#attribution-tags)). Streams to an Anthropic host are relayed but not recorded. `traffic_clear` deletes a host's streams with its exchanges, except the ones [cited as evidence](#traffic-retention), and reports them in `deleted_tcp_streams` and `kept_tcp_streams`.

**Reading streams.** `traffic_search` with `kind: "tcp"` lists the streams of a host (or `host:port`), newest first, optionally by tag label and by start time with `since` and `until`; without it, a `tcp_streams` count in the result says there are some. `traffic_get` with a stream's `tcp-` id returns what the client sent and what the server sent, up to 8 KiB of each; page a longer stream with `direction` and `offset`. Each direction is in order, but how the two interleaved is not recorded. The content is framed as target data, and bytes that are not readable text appear in hex as `\x{00 1F}`. So do characters that are invisible or change the direction of the text, such as U+202E and zero-width spaces, which could hide or disguise it. The zero-width joiner and non-joiner stay as they are only one at a time between two characters from U+0600 up, where Persian, Hindi and emoji need them. The traffic tools write out the same bytes and characters in HTTP exchanges and stream messages. A TCP stream is not searchable. The web UI's [Traffic page](/docs/web-ui/#tcp-streams) shows streams as text and hex.

**Streams as evidence.** `bind_finding_traffic` takes a stream's id like an exchange's, in any role, and a stream bound as `proof` or `verification` backs a scanner lead. Like an exchange, it shows that bytes were exchanged, not that they show the issue. A stream the target sent nothing in, such as one a port scan through `proxychains` leaves, is refused as `proof` or `verification`. A truncated stream can be bound, with a reminder to check that the recorded part shows the issue. A stream cannot verify a fact: `bind_fact_traffic` refuses it, since a service such as a shell sends back what the client typed. Run the session with `capture_command_output` and use `bind_fact_evidence` instead.

The listener admits clients the way the proxy does. A bare `:1080` binds loopback only; beyond loopback `ARTEX_PROXY_AUTH` is required, and clients other than loopback must send its user and password as the SOCKS5 username and password. The SOCKS5 username and password are also read as an [attribution tag](#attribution-tags), in the same form: the label as the username, the MAC as the password, and the `ARTEX_PROXY_AUTH` password after a dot beyond loopback. `identity proxy-tag --socks5` prints the URL:

```sh
artex-cc identity proxy-tag --data ./pentest --socks5 --proxy 127.0.0.1:1080 ops/alice
# socks5h://ops%2Falice:<mac>@127.0.0.1:1080
ncat --proxy 127.0.0.1:1080 --proxy-type socks5 --proxy-auth 'ops/alice:<mac>' 10.0.0.5 25
```

For `proxychains`, put the label and MAC unescaped in its configuration, as `socks5 127.0.0.1 1080 ops/alice <mac>`. With `ARTEX_PROXY_REQUIRE_TAG` on, a client without a valid tag is refused during authentication, loopback included. It refuses what the proxy refuses (the database, this server's own listeners, the SOCKS5 port included, on loopback and its own addresses, and link-local and cloud metadata addresses outside the IP and CIDR scope), with "connection not allowed" and an `egress.proxy_refused` alert; a destination it cannot resolve gets "host unreachable" and an `artex.tcp` record with `error.type`. Before that it applies the [scope policy](#scope-policy), as the proxy does to a CONNECT.

Chat agents' shells are not pointed at the listener: their `ALL_PROXY` stays the HTTP proxy. A command can use it explicitly, and under [executor egress](/docs/web-ui/#executor-egress) a loopback listener is reachable like the proxy, as is a listener beyond loopback at its own address. In Docker, set `ARTEX_SOCKS5=127.0.0.1:1080` in `.env` for the chat agents in the container; publishing it to the host also needs an address such as `0.0.0.0:1080` and a port mapping.

### Scope policy

The proxy checks the host of every plain-HTTP request and the target of every CONNECT, and the [SOCKS5 listener](#socks5-listener) the target of every CONNECT, against the active engagement's scope, the same rules `check_scope` applies. By default (`ARTEX_EGRESS_POLICY=alert`) a request outside the scope is still sent and recorded, and writes a `scope.out` [audit alert](#audit-log). With `block` the proxy answers it with `403` and the body `blocked by egress policy: host not in scope`, before resolving the name, and writes the alert; nothing reaches the host and nothing is recorded in the traffic store. With `observe` it only marks the record. The SOCKS5 listener does the same before it dials: under `block` it refuses the connection with reply `0x02` (connection not allowed by ruleset) and writes the alert, and its `artex.tcp` records carry the same fields. Each request inside a tunnel is checked again, on the host it is actually sent to, and its record's `server.address` names that host. That is the CONNECT target, whatever the `Host` header or HTTP/2 `:authority` says, so a request with another `Host` sent to an in-scope address, as in virtual host or fronting tests, is in scope, and one naming an in-scope host inside a tunnel to an out-of-scope address is not. A few requests go elsewhere and are checked on their own host: a plain-HTTP request naming another host and an absolute `http://` URL inside a TLS tunnel go out on a connection of their own, and a WebSocket upgrade is sent to its `Host` header's host, on port 443 unless it names one. A request to the CONNECT's own host and port is not alerted again, so an out-of-scope tunnel gives one alert, not one per request.

- A request is sent and recorded with the `Host` header its client set, unless that is empty, so a virtual host sweep works over `http://` and `https://`, also with names missing from DNS. Its URL decides where it goes, what is checked, which host it is filed under and whose [pacing](#pacing) budget it uses; over `https://` the CONNECT target does, so the record names the server the request went to. A `Host` outside the scope raises no `scope.out` alert. The TLS server name (SNI) is not recorded: `traffic_replay` sends the host of the URL or, where that is an IP address, the name in the `Host`, also if the client sent another or none. A plain-HTTP request to an Anthropic host always carries that host's name, and in a tunnel to one, a `Host` its certificate does not cover gets a `502`. So does an Anthropic name as the `Host` in a tunnel to any other server. Neither is sent.
- With `alert` or `observe`, an engagement with no host scope entries allows everything, as `check_scope` does, so nothing is flagged until a domain, IP, CIDR or company entry exists. With `block` it allows nothing but `ARTEX_EGRESS_ALLOW` and Anthropic hosts, and so does no engagement at all; an agent's first `add_task_scope` call then puts only its first host entry in force, and the others wait for approval, as do all lines agents add to a company. Each `serve` decides that from its own setting, so set the variable on every one that shares the database, with or without `--proxy`. An engagement that no longer exists, as after `delete_engagement`, allows nothing under any policy.
- With `block`, the proxy refuses every host not on `ARTEX_EGRESS_ALLOW` until it has read the scope.
- A pending entry an agent proposed is not in scope until it is approved on the web UI Scope page; a rule too broad to enforce matches nothing.
- Domain rules match a host name and its subdomains, `*.domain` rules subdomains only, and IP and CIDR rules match only a request that names an address: a name is not resolved to find an IP rule, so put names in scope as domains. A Unicode domain rule also matches its punycode form, which is what clients send, and the other way round; a trailing dot on a host is ignored. A host with a `%` is out of scope when the engagement has scope rules, whether it is an IPv6 zone (`fe80::1%eth0`), a percent-encoded character or a format string (`http://%s.example.com/`).
- `ARTEX_EGRESS_ALLOW` hosts are never flagged or blocked; their records carry `artex.destination_class` `infra`. Anthropic hosts are not checked at all, but a request inside a tunnel to an Anthropic host that is sent to another host is.
- With `block`, everything an agent fetches through the proxy that is not a target needs an `ARTEX_EGRESS_ALLOW` entry: package installs (for example `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `proxy.golang.org`), and, with `ARTEX_AGENT_PROXY` on, a web UI chat agent's own `claude` traffic to hosts other than Anthropic's, such as `WebFetch` and web search results, plugin marketplaces on `github.com` and remote MCP servers.
- Ports are not part of the scope: a host in scope is in scope on every port.
- The database, the server's own listeners and link-local and cloud metadata addresses are refused whatever the policy, and with `block` an out-of-scope one is refused by the scope check first.

The proxy follows the active engagement, the one `switch_engagement` last chose, so switching engagements changes what the proxy enforces, while the web UI Scope page edits the engagement `serve` started with. Once that engagement has a host scope, it [limits every other one](/docs/web-ui/#several-engagements): after a switch a host must be in both scopes, so Scope page edits still change what the proxy checks. With `block`, from the moment the active engagement changes until the new engagement's scope has been read, the proxy refuses every host not on `ARTEX_EGRESS_ALLOW`; it never keeps applying the previous engagement's scope, even when reading the new one fails. With `alert` or `observe` it checks only that limit in that time. The proxy keeps the scope in memory and rereads it after each scope change this process makes (MCP scope tools, `switch_engagement`, `import_engagement`, `delete_engagement` and the web UI Scope page), after a change another `serve` on the same engagement announces, and every 30 seconds, so a new or approved entry applies without a restart. With `block`, `serve` refuses to start when it cannot read the scope.

#### Near misses

A `scope.out` alert is a `notice` instead of a `warning` when the host is more likely a mistake than egress to somewhere unrelated, and the alert's `body` says why:

- The host shares its registered domain with an entry of the scope, as `cdn.example.com` does with `app.example.com`. Private suffixes count, so `one.github.io` and `two.github.io` are unrelated, as are two names under `co.uk`. An IP address, a single-label name and a public suffix such as `github.io` itself have no registered domain.
- An in-scope host redirected the same client to the host in the last five minutes, with a `301`, `302`, `303`, `307` or `308` whose `Location` names it. The same client means the same address and the same valid [attribution tag](#attribution-tags), or none. A redirect the out-of-scope host then sends does not count, nor does one in a tunnel the proxy does not intercept. Up to 1024 redirects are remembered, in memory.

A target chooses where it redirects to, so a near miss changes only that severity. The request is still blocked under `block`, `dest.exfil` and `body.large` are raised as for any other host, and `scope.out` with `body.large` is still `high`. Near misses are deduplicated apart from the other `scope.out` alerts, so neither hides the other. Route `notice` as well as `warning` to see every out-of-scope host.

#### New domains

`domain.new` (`info`) is raised for the first request, CONNECT or SOCKS5 connection of an engagement to an in-scope host of a registered domain, under every `ARTEX_EGRESS_POLICY`, with the host in `server.address` and the domain in `artex.registered_domain`. With an empty scope that is every new domain, except under `block`, where an empty scope has no host in it. A request that is then refused or whose host does not resolve raises it too. It is not raised for a host out of scope, which raises `scope.out` instead, one on `ARTEX_EGRESS_ALLOW`, an Anthropic host or a host without a registered domain, nor when there is no engagement.

The domains an engagement has reached are kept in the traffic index under `<data>/traffic`, so a restart, `traffic_clear` or [traffic retention](#traffic-retention) does not raise them again, and each engagement has its own. Domains in traffic recorded before ARTEX kept this list count as reached by every engagement, since that traffic does not say which one it belongs to. The list is read and written after the request is on its way, so the alert can come later than the request, whose time it carries. When it cannot be checked, because the traffic index stays locked while more than 1024 new domains wait or `serve` stops, or because another process holds it for more than 5 seconds, the alert is raised without the check and may repeat an earlier one.

### Exfiltration alerts

The recording proxy and the [SOCKS5 listener](#socks5-listener) raise two more [audit alerts](#audit-log) for data leaving to somewhere it should not. Neither blocks anything, and neither records the path, query or body of the request.

**`dest.exfil`** (`high`) is raised for a request, CONNECT or SOCKS5 connection to a service that takes data from anyone: paste sites, webhook and request capture, tunnels, anonymous file drops and messaging webhooks. ARTEX bundles [the list](https://github.com/SREsAreHumanToo/ARTEX-CC/blob/main/traffic/exfil_domains.txt). It is raised whatever `ARTEX_EGRESS_POLICY` is, also when `block` refused the request, and with no engagement or an empty scope. It is not raised for a host the scope names, one on `ARTEX_EGRESS_ALLOW`, which is where your own callback server belongs, or an Anthropic host. A tunnel and the requests in it to the same host raise it once. Interactsh and Burp Collaborator servers are not on the list, since nuclei and routine out-of-band tests use them; add those you do not use, such as `oast.fun`.

`ARTEX_EXFIL_DOMAINS` changes the list:

| Entry | Effect |
|-------|--------|
| `drop.example` | Adds the host and its subdomains |
| `*.drop.example`, `drop.example:8443`, `198.51.100.7`, `203.0.113.0/24` | Adds only the subdomains, that port of that host, the address or the range |
| `chat.example/api/hooks` | Adds requests at or below that path; `*` stands for one whole segment, as in `chat.example/api/*/hooks` |
| `-smee.io`, `-203.0.113.0/24` | Exempts the host and its subdomains, or the range, bundled or not |
| `-*` | Drops the bundled entries, so the others are the whole list |

An entry cannot hold a query, a user name or percent-encoding; write the path as it reads decoded. A value that is a single `host/path` entry is read as a file when one has that name. When none has, it is an entry only if the host has a dot and the last part of the path has none; otherwise `serve` stops, since it is more likely a mistyped file path. End the value with a comma to have it read as an entry.

A few bundled services share a host with ordinary use and are listed by path, such as Discord webhooks at `discord.com/api/webhooks`. A path is visible only in plain HTTP and in tunnels the proxy intercepts. A CONNECT that is blocked or [copied as raw bytes](#audit-log), and a SOCKS5 connection, show only the host, so they raise nothing for these. A client that resolves names itself and names only the address in its CONNECT or SOCKS5 request matches no name on the list, whatever `Host` header it sends inside; for SOCKS5, use `socks5h://` or its equivalent.

**`body.large`** (`warning`) is raised when a request body over 64 KiB, or more than that sent over one SOCKS5 connection, goes to a host outside the scope and not on `ARTEX_EGRESS_ALLOW`. For a SOCKS5 connection it is raised once, as the 64 KiB is passed and while the connection is still open. The size is in `http.request.body.size`, or in `artex.tcp.bytes_sent`, which counts the bytes sent up to then; the connection's `artex.tcp` record has the total. The scope that counts is the one when the connection opened, so a scope change applies to new connections. It includes requests the proxy does not record because the request or response body is 5 MiB or more; a request body that size sent without a `Content-Length` reports 5 MiB. With no scope to check against, it is not raised. Not counted, so an upload of any size raises only the alerts of its CONNECT or request:

- a CONNECT tunnel that is [relayed as raw bytes](#audit-log), such as `ssh` through the proxy,
- WebSocket messages,
- an upload split into requests of 64 KiB or less.

When one tagged client raises `scope.out` and `body.large` within five minutes, the second is raised to `high`, with `artex.alert.correlation` `exfil.out_of_scope_body`. A large upload over a new connection is therefore `high` at once. One that passes 64 KiB more than five minutes after its tunnel or SOCKS5 connection was opened stays `warning` unless the client raised another `scope.out` since. For five minutes after a large upload, the client's other `scope.out` alerts are `high` too, one record per host as usual. Untagged traffic is never correlated. With `observe`, `scope.out` is not raised, so `body.large` stays `warning`.

## Out-of-band interactions

`--oob URL` (or `ARTEX_OOB_URL`) points ARTEX at a self-hosted [interactsh](https://github.com/projectdiscovery/interactsh) server and registers the `oob_url`, `oob_interactions`, `oob_interaction` and `bind_finding_oob` tools, for blind and out-of-band testing (SSRF, blind XSS, out-of-band command injection, blind SQLi, XXE). ARTEX is only a client: it binds no listener of its own and does not reuse the recording proxy's CA. `oob_url` mints a fresh 33-character correlation subdomain to plant in a payload; when a target resolves or connects to it, the interactsh server records the callback, and `oob_interactions` lists it.

Callbacks are **fetched on demand**: each time an agent calls `oob_interactions`, ARTEX polls the server once, stores the new callbacks under the engagement that minted each correlation subdomain, prunes, and lists them. A self-hosted interactsh server (its default retention is 30 days) holds callbacks until the next fetch. These fetches go straight to the interactsh server and are **not** sent through the recording proxy, or any other proxy that `HTTPS_PROXY` names, so they do not appear in the `traffic_*` store.

The server drops callbacks as it hands them over, so a fetch runs to the end even when the client that asked for it times out or disconnects, and `serve` waits up to `--timeout` for one before it exits. Callbacks the database does not take are held in memory and stored on the next fetch or at exit. Docker kills a container 10 seconds after asking it to stop, so `docker-compose.oob.yml` raises that to 90.

An empty list only means something if nothing was lost, so `oob_interactions` adds `warnings` to its result when something may have been:

- The interactsh server had lost its state, for example in a restart, and ARTEX registered again. Names minted before work again, but callbacks to them until then may be gone.
- A fetch got no whole reply from the server.
- A callback was not stored: it was over 4 MiB as the server sends it (about 3 MiB of request), past the 256 MiB or 50,000 callbacks kept from one fetch, unreadable, refused by the database, or still not stored when `serve` shut down. The other callbacks of that fetch are kept. The warning does not say which name such a callback was for.
- Fetched callbacks to this engagement's names are still waiting to be stored.
- The `ARTEX_OOB_MAX` cap deleted callbacks. The warning names the domains, up to 10, and how many each lost: they were called back, even when the list shows nothing for them. A target can cause this by flooding one name.

The first three are kept in `oob-session.json`, and what the cap deleted in the database, so a later run and another `serve` on the same data directory report them too. The first three only concern names minted before the loss, so those older than every name listed are left out. Pass `subdomain` to check a single name: a target that sends an oversized request on purpose does not cast doubt on names minted later.

Some gaps give no warning:

- Callbacks past `ARTEX_OOB_RETENTION` are deleted, unless bound to a finding.
- A new `oob-session.json` is started when `ARTEX_OOB_URL` changes, the file is deleted or `--data` names another directory. Callbacks to names minted before are then no longer fetched, and the losses noted in the old file are gone. Mint new names.
- Callbacks in memory are lost when `serve` is killed rather than stopped.
- Another `serve` on the same data directory does not see callbacks this one has fetched and not stored yet.

The list cuts long values, such as the path, to 256 bytes and marks the callback `shortened`; `oob_interaction` returns up to 4 KiB of each.

`oob_url` checks the registration first and returns an error, minting nothing, when the server cannot be reached, since callbacks to that name would be lost.

A blind callback shows only that something reached your listener: anyone who learns the name can call it.

### Callbacks as evidence

`bind_finding_oob` cites a callback on a finding, with a role (`proof`, `verification`, `baseline` or `supporting`) and a note. One callback can support several findings. `list_findings` counts them as `oob_count`, and `oob_interactions` and `oob_interaction` name the findings a callback is bound to in `finding_ids`.

- **It needs the request beside it.** In no role does a callback back a [scanner lead](/docs/tools/enrichment-and-ingestion/#ingest_scanner_output), so a lead with nothing else bound cannot prove a goal. Bind the request that planted the name with `bind_finding_traffic`, or captured output with `bind_finding_evidence`, as `proof` too. `prove_goal` checks this for leads only. For a finding the agent reported itself, the agent judges whether the evidence is enough.
- **It is kept.** `ARTEX_OOB_RETENTION` and `ARTEX_OOB_MAX` never delete a callback bound to a finding, even one since dismissed or merged, so a target cannot flood out the evidence against it. Bound callbacks can take an engagement past the cap.
- **It follows a merge.** `merge_findings` copies the bindings to the kept finding. A dismissed or merged finding takes no new ones.

`delete_engagement` deletes the callbacks with their bindings. `export_engagement` includes neither, and `generate_report` does not list them.

The web UI shows bound callbacks in a [finding's detail panel](/docs/web-ui/#pages). Its Activity page, like `list_activity`, gets one entry of kind `callback` per engagement for each fetch that stored any: how many came to which names (the first 20), never what a sender wrote. If the entry cannot be written, `serve` logs a warning and the callbacks are still stored.

| Variable | Purpose | Default |
|----------|---------|---------|
| `ARTEX_OOB_URL` | The interactsh server to register with; same as `--oob`, and the flag wins when both are set | off |
| `ARTEX_OOB_TOKEN` | The server's auth token (`interactsh-server -token`; its `-auth` takes no value and makes up a token instead). A refused token stops `serve`; a server that is merely unreachable does not, and `oob_url` and `oob_interactions` register once it is back | none |
| `ARTEX_OOB_DOMAIN` | The domain minted correlation names are built under, when it differs from the `ARTEX_OOB_URL` host (a server reached through another name). `serve` refuses an IP address, since no name under one resolves | the URL host |
| `ARTEX_OOB_HOSTED_OK` | Allow a shared public interactsh server (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me`, `interact.sh`, `interactsh.com`). `serve` otherwise refuses one — in both `ARTEX_OOB_URL` and `ARTEX_OOB_DOMAIN`, before registering — since callbacks there are visible to the server's operator and other users | off |
| `ARTEX_OOB_RETENTION` | How long stored callbacks are kept, a Go duration that may start with days such as `7d`; `0` keeps them forever. Those bound to a finding are always kept | `30d` |
| `ARTEX_OOB_MAX` | How many of the newest callbacks to keep per engagement. Older ones are pruned with a warning in `oob_interactions`, unless bound to a finding; `0` means no cap | `10000` |

Retention and the cap are applied per engagement on each fetch, including the engagement whose tokens a callback matched even after `switch_engagement` has moved `serve` to another. A callback whose correlation subdomain matches no token any live engagement minted — for example one that arrives after its engagement was deleted — is reported as unmatched in a `oob.unmatched` [audit alert](#audit-log) and is not stored.

### Your own requests to a callback name

An agent may request a callback name itself, to check that it works. If that request goes through the [recording proxy](#scope-policy) or the SOCKS5 listener, the name is a host outside the engagement scope: it can raise `scope.out` and `body.large` [audit alerts](#audit-log), and `ARTEX_EGRESS_POLICY=block` refuses it. Put the names under your out-of-band domain on the allow list:

```sh
ARTEX_EGRESS_ALLOW="*.oob.example.com"
```

The bare domain, `oob.example.com`, is not enough: it matches only that host, and every callback name is a subdomain. The [scope gate exception](#scope-gate-exception) below does not cover the proxy. ARTEX's own fetches do not go through it and need no entry.

### Scope gate exception

Once an engagement has scope rules, the [chat-shell scope gate](/docs/web-ui/) and `capture_command_output` refuse a command that names a host outside the approved scope. A command may still name a host carrying one of **this engagement's own** minted correlation subdomains, so an agent can plant its callback domain in a payload. The exception is narrow: it matches only the exact 33-character subdomains this engagement minted with `oob_url` (looked up in the `oob_tokens` table), not the bare interactsh domain or a wildcard under it. A minted subdomain embeds a correlation id unique to this server registration, so it cannot stand in for a real target.

## CVE lookup

`--cve-lookup` (or `ARTEX_CVE_LOOKUP=1`) registers `cve_lookup`, which looks up the known vulnerabilities of a software version in the [National Vulnerability Database](https://nvd.nist.gov/) (NVD). It takes a CPE name, such as the ones [nmap `-sV`](/docs/tools/) leaves in an asset's `software` field, a product and version, or a CVE id. CVEs on CISA's list of known exploited vulnerabilities come first, then the most severe.

**What leaves your network.** Each lookup sends the CPE name, or the product and version, or the CVE id to `services.nvd.nist.gov`, a third party, which also sees your address. That tells it what software a target may run, so the tool is off by default. The requests carry the user agent `artex-cc`. ARTEX adds nothing about the host or the engagement, and the tool tells agents not to either. Requests go straight to the NVD, not through the recording proxy or any other proxy that `HTTPS_PROXY` names, so they do not appear in the recorded traffic. The [audit log](#audit-log) records that `cve_lookup` was called, but only a keyed digest of its arguments, so it does not show what was sent, or whether an answer kept from an earlier lookup was used. A URL, or something like `user:password@host`, is refused before anything is sent. That is a safety net for pasted addresses, not a filter: any other text in a product name is sent.

**A match is a lead, never a finding.** Distributions fix bugs without changing the version, so a fully patched Ubuntu PHP still reports `7.4.3`. The lookup uses the version without the distribution's part, such as `8.2p1` for `8.2p1-4ubuntu0.5`, and `warnings` says so. It also leaves out words that a build adds, such as `-log`, `-fips` or `-commercial`: MySQL `5.7.33-log` is 5.7.33 with logging on. `warnings` says that too. When the NVD lists the version exactly as you gave it, such as `1.24.17+k3s1` for K3s, the lookup uses it whole. For a distribution's version, such as `2.20.1-0ubuntu2.10`, it checks that only with a `cpe:2.3:` name. A prerelease stays one: `8.3.0~rc1-1` is 8.3.0 rc1. The agent has to test a CVE against the target before it reports it. When TCP and UDP services share a port, one asset stands for both and can show the protocol of one with the software of the other, so check which one runs it first.

**An empty result says why.** `status` tells the cases apart:

| `status` | Meaning |
|----------|---------|
| `matched` | The NVD links CVEs to this version. `matched` names the product it used |
| `no_match_for_version` | The NVD lists this version and has CVEs for this product, but links none to this version. This is the only status whose `total` can be 0 |
| `version_not_listed` | The NVD has CVEs for this product but does not list this version, or this patch level of it, and links none to it, so it may be too new or written differently. There is no count, and `warnings` may name the version to look up instead |
| `product_without_cves` | The NVD lists this product but has no CVE for any version of it, so it probably has them under another name. There is no count, and `candidates` lists other products that mention the name |
| `product_not_found` | The NVD knows no product by this name. No CVEs were looked up, and there is no count. `candidates` lists CPE names of products that mention it |
| `product_ambiguous` | Several products may be the one you mean, so there is no count, and `candidates` lists up to 10 of them |

The NVD often has a product under another name than a scanner or an HTTP header gives, and a small unrelated product under that one: `Apache` is a Debian package there, and the web server is `apache:http_server`. The lookup therefore compares the version too. When the NVD does not have it for the product that was named, but has it for others with that name, the lookup uses the only such product, or lists them in `candidates`. `matched` always names the product that was used, and `warnings` says so when it is not the one the CPE name gave.

`warnings` also says when the NVD does not list the version at all. Scanners can give a product the version of the web server in front of it, and that would match many CVEs that have nothing to do with the target. A part of a version, such as `2.4`, misses the CVEs of its releases. Some products have versions in the NVD that no scan reports, such as Exchange Server, which is `2019` with a cumulative update there: look those up by that name, not by build number.

**Recent CVEs.** The NVD takes weeks or longer to link a new CVE to products and versions, and some it never does. A search by version cannot find those, so `not_analyzed` lists the ones whose author names the product, with the versions the author gives, whatever version you asked for. It finds them by the product's name in their description, so one described only by a component's name is missed. Those whose author names no product at all are only counted, in `warnings`. For a name that thousands of CVEs mention, such as PHP, it reads only the newest 4000, and `searched_since` says from which date.

**Rate limit.** The NVD allows 5 requests in 30 seconds, and a lookup by version usually takes 3 to 8, so some take over 30 seconds. Without a key, lookups run one after another, and one that has waited two minutes for its turn fails. Set `ARTEX_NVD_API_KEY` to a [free key](https://nvd.nist.gov/developers/request-an-api-key) for 50. When the NVD refuses a request, which it also does when others behind the same address use up the limit, the lookup waits 33 seconds and tries that request once more. Answers are kept in memory for an hour. A lookup that fails returns an error, never an empty result. When only the search for recent CVEs fails, the rest is returned without `not_analyzed`, and `warnings` says so. The NVD's text search sometimes finds nothing by mistake, so an empty reply is asked for once more and then counts as failed.

| Variable | Purpose | Default |
|----------|---------|---------|
| `ARTEX_CVE_LOOKUP` | Register `cve_lookup`; same as `--cve-lookup` (`1`/`true`) | off |
| `ARTEX_NVD_API_KEY` | NVD API key, sent only to the NVD, for its higher rate limit | none |

This product uses the NVD API but is not endorsed or certified by the NVD.

## Proxy CA trust

`artex-cc init` generates a CA certificate at `traffic/_ca/mitmproxy-ca-cert.pem` (under the data directory) and prints OS-specific trust instructions. Until the CA is trusted, HTTPS through the proxy fails with certificate errors.

For a single tool, passing the CA explicitly is often simpler than trusting it system-wide:

```sh
curl --proxy http://localhost:8788 --cacert traffic/_ca/mitmproxy-ca-cert.pem https://app.example.com/
```

## Claude Code CLI through the proxy

A CLI Claude Code session only sends its tools' traffic through the recording proxy if the proxy variables are set. Setting them in the `env` block of `~/.claude/settings.json` covers every session, however `claude` was launched, and background agents too: Claude Code [reads that block itself](https://code.claude.com/docs/en/env-vars) and writes it into its own environment, which its tool commands inherit. `artex-cc init` prints the block with your data directory's paths filled in:

```json
{
  "env": {
    "HTTPS_PROXY": "http://127.0.0.1:8788",
    "HTTP_PROXY": "http://127.0.0.1:8788",
    "NO_PROXY": "localhost,127.0.0.1,::1",
    "NODE_EXTRA_CA_CERTS": "/path/to/data/runner-proxy-ca.pem",
    "SSL_CERT_FILE": "/path/to/data/runner-proxy-ca-bundle.pem",
    "CURL_CA_BUNDLE": "/path/to/data/runner-proxy-ca-bundle.pem",
    "REQUESTS_CA_BUNDLE": "/path/to/data/runner-proxy-ca-bundle.pem"
  }
}
```

- `HTTPS_PROXY` and `HTTP_PROXY` point at the `--proxy` address of `serve`. Change the port if yours differs. For a proxy beyond loopback, put the `ARTEX_PROXY_AUTH` credentials in both URLs, as `http://user:password@proxy-host:8788`; the settings file then holds that password in plaintext.
- `NO_PROXY` exempts loopback, so an HTTP MCP connection to `serve` (`http://localhost:9400/mcp`) is not sent through the proxy. Claude Code's own API traffic goes through the proxy into a separate stream (see below).
- `NODE_EXTRA_CA_CERTS` names a copy of the proxy CA, for Claude Code and Node tools. `SSL_CERT_FILE`, `CURL_CA_BUNDLE` and `REQUESTS_CA_BUNDLE` name a bundle of the proxy CA and the system's CAs, for OpenSSL-based tools, `curl` and Python `requests`. A bundle rather than the CA alone keeps HTTPS working to hosts the proxy does not intercept. `init` writes both files to the data directory, and `serve --proxy` rewrites them on every start. `artex-cc init --format json` returns the same block as `claude_settings_env`.

Restart Claude Code after editing the file. To record traffic only for a pentest, put the block in that project's `.claude/settings.json` instead.

### What bypasses the proxy

The variables only ask a tool to use the proxy. These connect directly and are not recorded:

- Non-HTTP tools and protocols: `nmap`, `ssh`, raw sockets, database clients, SMB and the like, unless they go through the [SOCKS5 listener](#socks5-listener).
- Tools that ignore the proxy variables, and commands that clear them.
- DNS: names are resolved by the tool or the system resolver, not through the proxy.
- Hosts in `NO_PROXY`.

Claude Code itself does not support SOCKS proxies. Confining chat agents' commands so they cannot go around the proxy is what [executor egress](/docs/web-ui/#executor-egress) does for the web UI; a CLI session has no equivalent.

### Claude Code's own API traffic

Claude Code honors the same proxy variables for its own requests, and the proxy keeps them apart from target traffic as the Anthropic stream. Anthropic hosts are `claude.ai` and every subdomain of `anthropic.com`, `claude.ai` and `claude.com` (`api.anthropic.com`, `mcp-proxy.anthropic.com`, `platform.claude.com` among them), the host of `ANTHROPIC_BASE_URL` in the environment of `serve`, and the hosts in `ARTEX_ANTHROPIC_HOSTS`. For those hosts the proxy:

- Never writes the exchange to the traffic index: the `traffic_*` tools, the web UI Traffic view and HAR export cannot see it, and `traffic_clear` cannot delete it.
- Does not apply rewrite rules, tampering hooks or [pacing](#pacing) to it.
- Verifies the host's upstream certificate against the system roots and the host name, which it skips for targets so it can record those with self-signed certificates. A request is never sent over a connection whose certificate failed: the client gets a `502` from the proxy and `anthropic.jsonl` a failed `artex.model_request`, so a host on the engagement network answering for `api.anthropic.com` never sees the credential. A WebSocket to an Anthropic host is refused the same way, since the proxy cannot verify its upstream. A gateway behind a private CA needs that CA in the system roots of `serve`.
- Forwards a request without the `close` token of its `Connection` header, which would otherwise cut a streamed response short, and still records the header as sent. Requests to targets keep their headers.
- Writes one line per exchange to `<data>/traffic-anthropic/<UTC date>.jsonl` (directory `0700`, files `0600`), outside `traffic/`: the audit attributes, the trace context, and the request and response headers with every credential header masked (`x-api-key`, `Authorization`, `Proxy-Authorization`, cookies, and any header named like a key, token, secret, password, credential or signature). `Authorization` keeps its scheme, as `Bearer [masked]`, so an API key can be told from an OAuth token. Masking happens before the line is written, so the credential never reaches disk. Prompts and completions are kept only with `ARTEX_ANTHROPIC_BODIES=1`.
- Keeps a request inside a tunnel to one of them in this stream also when it is [sent to another host](#scope-policy), since that host can be another name of a gateway. The scope policy checks it on the host it goes to, but the traffic index does not have it.
- Writes an `artex.model_request` record to `anthropic.jsonl` with the model, token counts, status, latency and request id, and the prompt only as a keyed hash (see [Audit log](#audit-log)). Streamed responses are passed to Claude Code event by event as they arrive.

Claude Code needs the proxy CA for this, which `NODE_EXTRA_CA_CERTS` provides, and `serve` holds the credential in memory while it forwards each request. To keep Claude Code's traffic off the proxy anyway, add `api.anthropic.com,mcp-proxy.anthropic.com,claude.ai,platform.claude.com` (and any gateway host) to `NO_PROXY`. For Amazon Bedrock, Google Vertex AI or a gateway that `ANTHROPIC_BASE_URL` does not name in the environment of `serve`, list its host in `ARTEX_ANTHROPIC_HOSTS`, or its traffic, credential included, is recorded as target traffic. Claude Code's other connections, such as error reporting to a third-party host, are not Anthropic hosts and are recorded as target traffic. The web UI runner gives each conversation's `claude` the variables itself, tagged with the conversation, unless `ARTEX_AGENT_PROXY=0` (see [Agent traffic](/docs/web-ui/#agent-traffic)).

## Claude Code telemetry

Claude Code can export its own metrics, events and traces over OpenTelemetry; see its [monitoring docs](https://code.claude.com/docs/en/monitoring-usage). ARTEX never turns this on. For web UI chat conversations, set Claude Code's variables in the environment of `serve`, which `claude` inherits:

```sh
export CLAUDE_CODE_ENABLE_TELEMETRY=1
export OTEL_METRICS_EXPORTER=otlp OTEL_LOGS_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
artex-cc serve --web
```

For traces, which are in beta, add `CLAUDE_CODE_ENHANCED_TELEMETRY_BETA=1` and `OTEL_TRACES_EXPORTER=otlp`. In Docker, set the variables in a `docker-compose.override.yml` (see [Docker overrides](#docker-overrides)), with a collector address the container can reach.

A settings file is not a substitute. Claude Code ignores the variables that turn telemetry on or choose where it goes in a project's `.claude/settings.json` and `.claude/settings.local.json`, and chat conversations never load those files. They load `~/.claude/settings.json` only with `ARTEX_CHAT_USER_CONFIG=1`, and an `OTEL_RESOURCE_ATTRIBUTES` in its `env` can replace the one ARTEX sets.

With `serve --proxy`, `claude` also has the proxy variables, so exports to a collector that is not on loopback can go through the recording proxy and be recorded and checked against the scope as target traffic. Use a collector on loopback, or set `ARTEX_AGENT_PROXY=0`.

When `CLAUDE_CODE_ENABLE_TELEMETRY` is on in the environment of `serve`, ARTEX adds these to `OTEL_RESOURCE_ATTRIBUTES` for each conversation's `claude`, after your own entries. Claude Code can also send usage metrics to Anthropic, depending on your account, and these include the resource attributes; `DISABLE_TELEMETRY=1` turns that off.

| Attribute | Value | In the [audit log](#audit-log) |
|-----------|-------|------------------|
| `artex.task_id` | The active engagement when the process started | `artex.task_id` of `artex.tool_call` records |
| `artex.identity` | `chat/<conversation id>` | `artex.identity` |
| `artex.instance_id` | This run of `serve` | `service.instance.id` of every record |

- An `artex.*` attribute you set yourself is kept, and ARTEX does not add its own for that key.
- Conversations have no engagement of their own: their tool calls work on the active one. The attributes are fixed while a process runs, so after `switch_engagement` a conversation already running keeps the old `artex.task_id` until its `claude` starts again. The `artex.task_id` of an `artex.tool_call` record is the active engagement when the call finished.
- `artex.instance_id` changes each time `serve` starts, unless you set `service.instance.id` in `OTEL_RESOURCE_ATTRIBUTES`.
- `OTEL_SERVICE_NAME`, and `service.name` in `OTEL_RESOURCE_ATTRIBUTES`, name ARTEX in its audit log. ARTEX removes both for `claude`, which reports its own `service.name`, `claude-code`. Your other entries are passed on unchanged.
- Percent-encode spaces, commas, semicolons, `=`, `%`, double quotes, backslashes and non-ASCII characters in your values, and keep each value under 255 characters. One malformed entry can make Claude Code drop every resource attribute, ARTEX's included.

To join the two beyond these attributes:

- `trace_id`: with traces on, Claude Code sends a `traceparent` header with its conversation requests to the Anthropic API (behind a gateway set in `ANTHROPIC_BASE_URL`, only with `CLAUDE_CODE_PROPAGATE_TRACEPARENT=1`), and with `--proxy` the `artex.model_request` record of each has its `trace_id` and `span_id`. `artex.tool_call` records have none.
- `session.id`: Claude Code's session id. For a chat conversation it is the `session_id` that `GET /api/conversations` returns, and with `serve --stdio` the `session.id` of `artex.tool_call` records (see [Audit log](#audit-log)).

ARTEX adds nothing to a Claude Code session you start yourself, such as one that uses `serve --stdio`. Commands that agents run get no `OTEL_*` variables.

## Shell completion

```sh
eval "$(artex-cc completion zsh)"    # or bash, fish
```
