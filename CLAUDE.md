ARTEX is an MCP tool server for autonomous pentesting with Claude Code. 80 tools, PostgreSQL backend, recording proxy, evidence capture. You bring the brain, ARTEX brings the hands.

## Quick setup

```sh
# 1. Start PostgreSQL (pick one)
docker compose up -d postgres          # Docker
createdb ccartex                       # or use an existing PostgreSQL

# 2. Initialize an engagement
artex-cc init --pg "postgres://localhost/ccartex" --goal "Pentest example.com"

# 3. Add MCP config (the init command prints this too)
```

Add to `~/.claude.json` (or project `.mcp.json`):

```json
{
  "mcpServers": {
    "artex": {
      "command": "artex-cc",
      "args": [
        "serve", "--stdio",
        "--pg", "postgres://localhost/ccartex",
        "--proxy", "127.0.0.1:8788"
      ]
    }
  }
}
```

Without `--proxy`, traffic capture tools are not registered.

**Docker (all-in-one):** `docker compose up` starts PostgreSQL and ARTEX together with the web UI on. The `artex` container prints a banner on every start with the URL (`http://localhost:9400`) and, until a password is set, a one-time setup token; reprint it on a running container with `docker compose exec artex artex-cc web-info --data /app/data` (`podman compose exec` under Podman). For MCP, use `http://localhost:9400/mcp` (type `http`) with the bearer token from `/app/data/mcp-config.json` in the container (generated once and kept in `/app/data/mcp-token`; delete that file and restart to rotate), or the Docker stdio config from the [getting started](https://artex-cc.com/docs/getting-started/#docker) page. Chat agents' shell commands in the container can reach only the recording proxy, DNS and in-scope addresses other than loopback, link-local, the host's own and the database's (`ARTEX_EXEC_EGRESS=scope`, with `NET_ADMIN` granted), and the proxy refuses the database, the server's own listeners and link-local and cloud metadata addresses; if `serve` exits with `installing the firewall failed`, set `ARTEX_EXEC_EGRESS=off` in `.env`. The database password is generated on first start into the `secrets` volume (or set `POSTGRES_PASSWORD` in `.env`); an `ARTEX_PG` in `.env` that still carries the old `ccartex` password must drop it after upgrading; see [Docker database password](https://artex-cc.com/docs/configuration/#docker-database-password).

## Start a pentest

After setup, open Claude Code and ask:

> Pentest example.com, starting with reconnaissance.

Claude calls `graph_overview` to orient, then drives the engagement: inserting assets, planning intents, testing surfaces, recording findings, and tracking coverage. If you stop and resume later, `graph_overview` brings it back up to speed.

## Hands-free mode

```
/loop 5m Continue the pentest: call graph_overview, assess progress, dispatch subagents for open intents, prove goals when evidence exists.
```

Claude runs autonomously on a 5-minute loop. You can steer it with a hint from the web UI or walk away and review findings later.

## Key flags

| Flag | Purpose |
|------|---------|
| `--proxy 127.0.0.1:8788` | Start the recording MITM proxy for traffic capture. A bare `:port` binds loopback; a non-loopback address needs `ARTEX_PROXY_AUTH=user:password`, which clients other than loopback must send |
| `--socks5 127.0.0.1:1080` | Start a SOCKS5 listener (CONNECT only) that records raw TCP streams, for `ssh`, `nc` or `proxychains` (or `ARTEX_SOCKS5`). Needs `--proxy`; binds and authenticates like it, its username and password are read as the attribution tag, it refuses what the proxy refuses, and each stream writes an `artex.tcp` audit record. Keeps up to 4 MiB per direction; read with `traffic_search` (`kind: "tcp"`) and `traffic_get`, and bound to findings with `bind_finding_traffic`; chat shells are not pointed at it |
| `--oob https://oob.example.com` | Register with this interactsh server for out-of-band interaction callbacks (DNS, HTTP, SMTP) and register the `oob_url`, `oob_interactions`, `oob_interaction` and `bind_finding_oob` tools (or `ARTEX_OOB_URL`). ARTEX is a client only: it binds no listener and does not reuse the proxy CA. `ARTEX_OOB_TOKEN` authenticates; the registration is kept in `oob-session.json` under `--data`. Callbacks are fetched on demand when `oob_interactions` runs (not through the recording proxy or any other proxy), so a self-hosted interactsh server (its default retention is 30 days) holds them until then. A fetch runs to the end even if the client disconnects, and `oob_interactions` results carry `warnings` when callbacks may have been lost (the server lost its state, a reply broke off, a callback was too large) or the `ARTEX_OOB_MAX` cap deleted some, naming their domains; `oob_url` mints nothing while the server cannot be reached. `bind_finding_oob` cites a callback on a finding, which keeps it past retention and the cap; in no role does it back a scanner lead. The scope gate and `capture_command_output` let a command name a host carrying one of this engagement's own minted correlation subdomains even when it is not in the approved scope, so a payload can plant it. Requests an agent sends to such a name through the recording proxy raise `scope.out` alerts unless `*.` and the out-of-band domain is on `ARTEX_EGRESS_ALLOW` |
| `--cve-lookup` | Register `cve_lookup`, which finds the known CVEs of a detected version in the NVD, exploited ones first (or `ARTEX_CVE_LOOKUP=1`). Off by default: each lookup sends the product and version, a CPE name or a CVE id to `services.nvd.nist.gov`, directly and not through the recording proxy. Matches are leads, never findings. `status` says whether the answer holds for the version, and `not_analyzed` lists recent CVEs the NVD has not linked to versions yet |
| `ARTEX_NVD_API_KEY` | Env var: free NVD API key for `--cve-lookup`, which raises its limit from 5 to 50 requests in 30 seconds; a lookup by version usually takes 3 to 8 |
| `--data ./pentest` | Set the directory for traffic, evidence, and config |
| `--debug` | Enable debug-level logging (verbose) |
| `--pg DSN` | PostgreSQL connection string (or set `ARTEX_PG` env var) |
| `--stdio` | Use the stdio transport instead of HTTP |
| `--listen localhost:9400` | HTTP listen address, the default transport (or `ARTEX_LISTEN`; a non-loopback address, or `serve` as root on Linux, where agents' commands run as executor users that reach loopback, needs `ARTEX_MCP_TOKEN` unless `--web` is set) |
| `--web` | Serve the web UI and REST API alongside `/mcp`, which then requires a bearer token, generated once into `mcp-token` in the data directory (or `ARTEX_MCP_TOKEN`) and written to `mcp-config.json` there |
| `--auth` | Require password login for the web UI (or `ARTEX_AUTH`); always on when `--web` listens on a non-loopback address, and when agents' commands run on this host as executor users (`serve` as root on Linux) or the chat shell is on, since they can reach a loopback listener |
| `--allowed-host HOST` | Accept this Host (and Origin on web UI writes) from a same-host reverse proxy; repeatable or comma-separated (or `ARTEX_ALLOWED_HOSTS`). Forces `--auth` with `--web`, needs `ARTEX_MCP_TOKEN` without it, rejected with `--stdio`. `X-Forwarded-Host` is never trusted |
| `--require-identity` | Refuse intent claims from callers without a verified `X-Artex-Identity` header (or `ARTEX_REQUIRE_IDENTITY`; HTTP only, rejected with `--stdio`) |
| `--claude-bin PATH` | Path to the `claude` CLI the web UI runner launches (or `ARTEX_CLAUDE_BIN`, default `claude`) |
| `--audit-dir DIR` | Directory for the audit streams `target.jsonl`, `agent.jsonl` and `anthropic.jsonl` (or `ARTEX_AUDIT_DIR`, default `<data>/audit`). Always on; files rotate at 100 MiB or a new UTC day |
| `--plugin-dir DIR` | Plugin directory (or `ARTEX_PLUGIN_DIR`, default `~/.artex/plugins`) |
| `--no-plugins` | Disable plugin loading |
| `--timeout 30` | Graceful shutdown timeout in seconds |
| `ARTEX_PUBLIC_URL`, `ARTEX_PUBLIC_PROXY` | Env vars: web UI URL and proxy address the `serve --web` startup banner and `web-info` show, for a server reached through a published port or another name (default the listen address and, for `serve`, the `--proxy` address; the Docker image sets both, and `docker-compose.yml` matches them to `ARTEX_WEB_PORT` and `ARTEX_PROXY_PORT` unless you set `ARTEX_PUBLIC_URL`) |
| `ARTEX_COOKIE_SECURE` | Env var: force the web UI session cookie's `Secure` flag on (`true`) or off (`false`); unset, it is on when allowed hosts are set; `false` sends the cookie in cleartext over plain HTTP |
| `ARTEX_WEB_PASSWORD_FILE` | Env var: file with the web UI password or its bcrypt hash (`artex-cc web-password --hash` prints one), read at every start and applied over any other password in place of the setup token; turns login on, and `serve` refuses to start when the file is missing, invalid or accessible to other users (use `chmod 600`), or when others can write to a directory on the way to it. Without it, `artex-cc web-password --data DIR` sets the password from a prompt or stdin and ends every session |
| `ARTEX_AUDIT_HEARTBEAT` | Env var: how often each audit stream gets an `artex.heartbeat` record (at least `1s`, default `60s`) |
| `ARTEX_AUDIT_RETENTION` | Env var: how long rotated audit files are kept, a Go duration that may start with days such as `7d` or `1d12h`; `0` keeps them forever (default `7d`). Per stream: `ARTEX_AUDIT_RETENTION_TARGET`, `_AGENT`, `_ANTHROPIC`. Pruned at startup and hourly; the active file is never deleted. Local files only |
| `ARTEX_AUDIT_RETENTION_BYTES` | Env var: size cap per audit stream (bytes, or a `KiB`/`MiB`/`GiB` suffix); the oldest rotated files go first while a stream is over it (default `0`, no cap). Per stream: `ARTEX_AUDIT_RETENTION_BYTES_TARGET`, `_AGENT`, `_ANTHROPIC` |
| `ARTEX_TRAFFIC_RETENTION` | Env var: how long `serve --proxy` keeps recorded traffic, in the same durations; `0`, the default, keeps it forever. Exchanges and raw TCP streams cited by a finding, fact, coverage entry or other engagement text are always kept. Override for the Anthropic store: `ARTEX_TRAFFIC_RETENTION_ANTHROPIC`. Pruned at startup and hourly; `artex-cc traffic purge --before DATE [--dry-run]` does it by hand |
| `ARTEX_MCP_MASK_CREDENTIALS` | Env var: mask the stored passwords of the current engagement, and of one a call names in `task_id`, as literal whole tokens, in MCP tool results and the `artex://engagement` resource (`1`/`true`; default off). Passwords under 8 characters are never masked, 8 to 11 only when they mix three of lowercase, uppercase, digits and symbols, 12 or more always; the credential tools and `export_engagement`'s credential records are never masked |
| `ARTEX_AUTONOMOUS` | Env var: make `graph_overview` results open with `operating_mode`, telling the agent to keep working without asking for hints or to be stopped until goals are proven or waived, surfaces are tested or a wrap-up says to stop (`1`/`true`; default off). For unattended runs such as `/loop`; the eval runner sets it |
| `ARTEX_INTENT_LEASE` | Env var: how long a `start_intent` claim stays exclusive before another session may take it over, in whole minutes (for example `45m`; default `30m`) |
| `ARTEX_WRAPUP` | Env var: `off` ignores automatic wrap-up signals (usage limits, budgets); manual wrap-up from `request_wrapup` or the web UI still works. Read per process, so set it on every `serve` sharing the database (default `on`) |
| `ARTEX_WRAPUP_SOFT`, `ARTEX_WRAPUP_HARD`, `ARTEX_WRAPUP_WEEKLY_SOFT` | Env vars: utilization fractions at which the web UI runner sets wrap-up `soft` (five-hour, default `0.85`), `hard` (default `0.95`) and weekly `soft` (default `0.95`) |
| `ARTEX_WRAPUP_GRACE` | Env var: at `hard`, how long a web UI conversation in a turn may go without activity before it is stopped; a tool call waiting for an Intercept approval counts as activity (whole seconds from `1s` to `1h`, default `3m`) |
| `ARTEX_WRAPUP_RESUME` | Env var: resume web UI conversations a usage limit stopped or paused, or that wrapped up for one, after the usage window resets (default off) |
| `ARTEX_WRAPUP_BUDGET_USD` | Env var: web UI runner spend budget for the engagement, `soft` at the soft share (default 85%) and `hard` at 100% (default `0`, off) |
| `ARTEX_AGENT_SCOPE_AUTO_APPROVE` | Env var: enforce agents' scope widening at once instead of holding it for approval on the web UI Scope page, still marked auto-approved (`1`/`true`; overrides `init --agent-scope-auto-approve` and, like it, applies only to the engagement in `.artex.json`). Reopens the prompt-injection scope risk on purpose; for unattended lab runs |
| `ARTEX_CHAT_SHELL` | Env var: give web UI chat agents the `Bash` tool (`auto`, the default: only when `serve` runs as root on Linux, as in Docker, where each command runs as an unprivileged user; `on`; `off`). Without that drop, chat agents also get no `capture_command_output` unless it is `on`. Both need Claude Code 2.1.295 or later. A `PreToolUse` hook blocks commands naming targets outside the approved scope |
| `ARTEX_CHAT_ALLOWED_TOOLS` | Env var: extra tools web UI chat agents may use without asking, comma-separated (default none). Accepts only `WebSearch`, `WebFetch`, `WebFetch(domain:HOST)` for one exact host, and `TodoWrite`; any other entry stops `serve`. Each call still goes through the `PreToolUse` hook, so Intercept rules apply, but the hook does not check `WebFetch` URLs against the scope, and `ARTEX_EXEC_EGRESS` does not cover them. With `ARTEX_AGENT_PROXY` on they go through the recording proxy, where `ARTEX_EGRESS_POLICY` applies: a `scope.out` alert for a host outside scope by default, a `403` under `block` |
| `ARTEX_APPROVAL_TIMEOUT` | Env var: how long a chat tool call an Intercept `ask` rule matches waits for approval before it is denied (`1s` to `1h`, default `5m`) |
| `ARTEX_CHAT_USER_CONFIG` | Env var: let web UI chat conversations load the server user's Claude Code settings, plugins, skills and `CLAUDE.md` (`1`/`true`; default off, so they load only the runner's own settings). Project and local settings never load, since the shell can write the workspace |
| `ARTEX_EXEC_UID`, `ARTEX_EXEC_GID` | Env vars: where the range of uids and gids chat agents' `Bash` commands run as starts (default `10001`). Each conversation gets its own pair from the next 49999 ids, recorded in `chat-mcp/exec-ids.json` so it survives restarts; the base id itself is never given out |
| `ARTEX_EXEC_ACCOUNTS` | Env var: add an `/etc/passwd` and `/etc/group` entry for each executor id as it is given out, so tools that look up the current user, such as `ssh`, work (`1`/`true`; the Docker image sets it) |
| `ARTEX_EXEC_EGRESS` | Env var: block chat agents' `Bash` commands and `capture_command_output` from connecting anywhere but loopback, where the recording proxy listens, and DNS (`proxy`), or also the in-scope IPs, CIDRs and resolved domain names (`scope`), with an iptables chain on the executor uid range (default `off`, `scope` in Docker). Needs serve as root on Linux, `--proxy`, `iptables`, `CAP_NET_ADMIN` and `CAP_SETPCAP`; when any of them is missing, `serve` refuses to start, with or without `--web`, so where the container cannot install the firewall, set `off` in `.env` (`docker-compose.yml` grants `NET_ADMIN`). Commands then run with `no_new_privs`, since packet sockets bypass iptables, so `nmap` SYN, UDP and OS scans and ARP discovery are unavailable to them, and under a seccomp filter that refuses the kinds of socket iptables cannot attribute (SMC, RxRPC, RDS, PPPoE, MPTCP and others), `io_uring` and 32-bit programs (amd64 and arm64 only). Without `ip6tables` and with no IPv6 beyond `lo`, only IPv4 is restricted. Each `serve` has its own `ARTEX-EXEC-<suffix>` chain, removed after its executors stop; a start removes chains whose owner is gone |
| `ARTEX_EXEC_EGRESS_PIN` | Env var: in `scope` mode, hold each domain rule to the addresses its first resolution returned, so a target that repoints its own in-scope name gets only the proxy for the new address, with an `egress.scope_dns_moved` audit alert either way (`on`, the default, or `off` to follow every new address, for CDN-backed targets). Pins are kept in memory: editing a rule or restarting `serve` pins afresh |
| `ARTEX_ANTHROPIC_HOSTS` | Env var: extra hosts for the recording proxy's Anthropic stream, comma-separated `host`, `host:port` or `*.domain` (for gateways, Bedrock or Vertex AI). Always included: `claude.ai`, subdomains of `anthropic.com`, `claude.ai` and `claude.com`, and the host of `ANTHROPIC_BASE_URL` |
| `ARTEX_ANTHROPIC_BODIES` | Env var: keep request and response bodies in the Anthropic store `<data>/traffic-anthropic/` (`1`/`true`; default off, metadata and masked headers only) |
| `ARTEX_UNOWNED_CHANGE_THRESHOLD` | Env var: how long an unrestored target change may go with no live claim before it is flagged, in whole minutes (default `10m`) |
| `ARTEX_OOB_URL`, `ARTEX_OOB_TOKEN` | Env vars: the interactsh server `--oob` fetches callbacks from and the token it was started with (`interactsh-server -token`). `ARTEX_OOB_URL` is the same as `--oob`; the flag wins when both are set |
| `ARTEX_OOB_DOMAIN` | Env var: the domain minted correlation names are built under, when it differs from the `ARTEX_OOB_URL` host (a server reached through another name). Default: the URL host; required when that is an IP address, which `serve` refuses since no name under one resolves |
| `ARTEX_OOB_HOSTED_OK` | Env var: allow a shared public interactsh server (oast.pro, oast.live, oast.site, oast.online, oast.fun, oast.me, interact.sh, interactsh.com) in `ARTEX_OOB_URL` (`1`/`true`). `serve` otherwise refuses one, since callbacks there are visible to its operator and other users (default off) |
| `ARTEX_OOB_RETENTION` | Env var: how long recorded callbacks are kept, a Go duration that may start with days such as `7d`; `0` keeps them forever (default 30 days). Those bound to a finding are always kept. Pruned per engagement each time `oob_interactions` fetches |
| `ARTEX_OOB_MAX` | Env var: how many of the newest callbacks to keep per engagement; older ones are pruned with a warning in `oob_interactions`, unless bound to a finding (default `10000`; `0` means no cap) |
| `ARTEX_NOISE_PROFILE` | Env var: pace traffic to targets per host: `off`, `quiet` (2 requests/s per host, burst 4), `balanced` (5/s, burst 10) or `aggressive` (20/s, burst 40), any case. Applies to requests through the recording proxy (rate and jitter only), once per SOCKS5 connection and to the `enrich_*` HTTP probe (also an in-flight cap and backoff on `429` and `503`); traffic that bypasses the proxy is not paced. An unknown name is logged at startup and treated as `off` (default `off`) |
| `ARTEX_EGRESS_POLICY` | Env var: what the recording proxy does with a request, or CONNECT, to a host outside the engagement scope: `alert` records it and writes a `scope.out` audit alert, `block` answers `403` (`blocked by egress policy: host not in scope`) plus the alert, `observe` only records it (default `alert`). Unapproved scope entries are out of scope, an empty scope allows everything (under `block`, with no engagement too, only `ARTEX_EGRESS_ALLOW`), a deleted engagement allows nothing, the proxy follows `switch_engagement` within the scope of the engagement `serve` started with, once that has one (under `block`, refusing all but the allow-list until the new scope is read), and Anthropic hosts are never checked. Requests inside a tunnel are checked on the host they are sent to, the CONNECT target unless go-mitmproxy dials another. Scope changes apply without a restart. The SOCKS5 listener applies it to each CONNECT before dialing (`block` replies `0x02`). `artex.http`, `artex.tunnel` and `artex.tcp` records carry `artex.in_scope`, `artex.scope_rule`, `artex.destination_class` and `artex.policy_action` |
| `ARTEX_EGRESS_ALLOW` | Env var: hosts the egress policy never flags or blocks, such as package registries or your own callback server: `host`, `host:port`, `*.domain`, an IP address or a CIDR, separated by commas or spaces (`#` starts a comment), or the path of a file holding them. Under `block`, agents' package installs and a web UI chat agent's own non-Anthropic traffic need entries here |
| `ARTEX_EXFIL_DOMAINS` | Env var: changes the bundled list of services known for exfiltration (paste, webhook capture, tunnel, file drop, messaging webhook) that raise a `dest.exfil` audit alert: `host` (with its subdomains), `host:port`, `*.domain`, `host/path`, an IP address or a CIDR adds an entry, `-` before any of these but `host/path` exempts it, and `-*` drops the bundled list. Separators, comments and the file form are those of `ARTEX_EGRESS_ALLOW`; an invalid entry stops `serve`. Hosts in scope or on `ARTEX_EGRESS_ALLOW` never raise the alert, and it never blocks a request |
| `ARTEX_PROXY_REQUIRE_TAG` | Env var: answer `407` to any CONNECT or plain-HTTP request through the recording proxy without a valid attribution tag, and refuse such SOCKS5 clients, loopback included (`1`/`true`; default off). A tag is a label sent as the proxy user with a MAC under `proxy-tag.key` as the password (`artex-cc identity proxy-tag LABEL` prints the URL); beyond loopback the `ARTEX_PROXY_AUTH` password follows the MAC after a dot. Tags are `claimed` in audit records, never proof of the sender |
| `ARTEX_AGENT_PROXY` | Env var: give each web UI chat conversation's `claude` the recording proxy and CA variables, tagged `chat/<conversation id>`, so its own HTTP traffic is recorded and its Anthropic API calls land in the Anthropic stream (`0`/`false` opts out; its `Bash` commands, which carry the same tag, use the proxy either way; default on with `--proxy`). `claude` also gets `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. The proxy verifies Anthropic hosts' upstream certificates (system roots) and refuses to send to one that fails; target upstreams stay unverified. Observational, not enforcement: tools ignoring the proxy variables, non-HTTP protocols and DNS bypass it |

## Credential encryption

Set `ARTEX_CREDENTIAL_KEY` (hex-encoded 32-byte AES-256-GCM key) to encrypt stored credentials. Without it, credentials are stored in plaintext and the server logs a warning. To change the key, set the old one as `ARTEX_CREDENTIAL_KEY_PREVIOUS`, restart `serve`, run `artex-cc credentials rekey --data <data>` (`--dry-run` only counts), then unset it.

## Proxy CA trust

The `init` command generates a CA certificate at `<data>/traffic/_ca/mitmproxy-ca-cert.pem` and prints OS-specific trust instructions. Without trusting the CA, HTTPS interception through the recording proxy will fail with TLS errors.

## Claude Code CLI through the proxy

A CLI session's tools only use the recording proxy if the proxy variables are set. `init` prints an `env` block for `~/.claude/settings.json` (Claude Code applies it to itself and its tool commands, background agents included):

```json
{
  "env": {
    "HTTPS_PROXY": "http://127.0.0.1:8788",
    "HTTP_PROXY": "http://127.0.0.1:8788",
    "NO_PROXY": "localhost,127.0.0.1,::1",
    "NODE_EXTRA_CA_CERTS": "<data>/runner-proxy-ca.pem",
    "SSL_CERT_FILE": "<data>/runner-proxy-ca-bundle.pem",
    "CURL_CA_BUNDLE": "<data>/runner-proxy-ca-bundle.pem",
    "REQUESTS_CA_BUNDLE": "<data>/runner-proxy-ca-bundle.pem"
  }
}
```

Match the port to `--proxy`; a non-loopback proxy needs the `ARTEX_PROXY_AUTH` credentials in both URLs (`http://user:password@host:8788`). The bundle is the proxy CA plus the system CAs, written by `init` and rewritten by `serve --proxy`. `NO_PROXY` keeps loopback (HTTP MCP) off the proxy. Claude Code's own API calls go through it as the Anthropic stream (`claude.ai` and subdomains of `anthropic.com`, `claude.ai` and `claude.com`, the host of `ANTHROPIC_BASE_URL` in serve's environment, and `ARTEX_ANTHROPIC_HOSTS`): never written to the traffic index, so `traffic_*` and `traffic_clear` cannot reach them, and stored in `<data>/traffic-anthropic/` with credential headers masked before writing, metadata only unless `ARTEX_ANTHROPIC_BODIES` is set, plus an `artex.model_request` record in `anthropic.jsonl` with the prompt only as a keyed hash. Bedrock, Vertex AI or gateway hosts not named by `ANTHROPIC_BASE_URL` must be listed in `ARTEX_ANTHROPIC_HOSTS`, or they are recorded as target traffic. Non-HTTP tools (`nmap`, `ssh`) not sent through `--socks5`, tools that ignore the proxy variables, and DNS bypass the proxy and are not recorded.

## Common issues

**PostgreSQL not running:** `artex-cc serve` exits with "failed to open store". Start PostgreSQL or run `docker compose up -d postgres`.

**Engagement config unreadable:** "failed to load engagement config" means `.artex.json` in the data directory exists but could not be read or parsed. It is written owner-only (0600), so the usual cause is running `serve` as a different user than `init`; otherwise check that the file is valid JSON.

**No engagement:** if tools report "requires a task context", `serve` found no `.artex.json` and started without an engagement. Run `artex-cc init` first, or point `--data` at the directory where you ran init.

**Credential key invalid:** "invalid credential key" means `ARTEX_CREDENTIAL_KEY` is set but not valid hex or not 32 bytes. Unset it to skip encryption, or generate a valid key: `openssl rand -hex 32`.

**Proxy CA not trusted:** HTTPS traffic through the proxy fails with certificate errors. Trust the CA cert (see `artex-cc init` output for the command).

**Traffic tools missing:** The `traffic_*` tools, `bind_finding_traffic` and `bind_fact_traffic` only appear when `--proxy` is set on `serve` (`artex-cc tools` marks them).

**Proxy address already in use:** `serve` exits with "failed to open traffic proxy" when it cannot listen on the `--proxy` address, usually because another `--stdio` session's `serve` holds it. For several sessions on one engagement, run one HTTP `serve` with `--proxy` and connect every session to it. For different engagements, give each its own fixed port (`--data` defaults to the launch directory, so one user-level config with a fixed `--proxy` collides across projects). A throwaway `--proxy 127.0.0.1:0` only helps an extra session with the same `--data`, and only reads what the port owner records while it runs.

## Shell completion

```sh
eval "$(artex-cc completion zsh)"    # or bash/fish
```
