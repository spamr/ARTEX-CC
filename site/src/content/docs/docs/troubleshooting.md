---
title: Troubleshooting
description: Fixes for the errors people hit most often when setting up ARTEX.
---

## `failed to open store`

`artex-cc serve` cannot reach PostgreSQL with the DSN you gave. Start PostgreSQL, or run `docker compose up -d postgres`, and check the DSN with:

```sh
artex-cc health --pg "postgres://localhost/ccartex"
```

When the address does not answer at all, as behind a firewall, `serve` and `init` give up after 10 seconds. For a database that needs longer, set `connect_timeout` in the DSN, in seconds: `postgres://db.example/ccartex?connect_timeout=30`. `0` means the 10 seconds, not no limit. With several addresses, each one gets that time.

## `failed to load engagement config`

`.artex.json` in the data directory exists but could not be read or parsed. It is written owner-only (0600), so the usual cause is running `serve` as a different user than `init`; otherwise check that the file, which the message names, is valid JSON. If it is empty or cut off, as a full disk could leave it in earlier versions, run `artex-cc init` with the same `--data` for a new engagement. Earlier ones stay in the database. The Docker container does so by itself when the file is empty. See [Data directory](/docs/configuration/#data-directory).

## Tools report `requires a task context`, or the board is empty

`serve` found no `.artex.json` in its data directory, so it started without an engagement. With no `--data`, the data directory is the server's working directory, which for an MCP client is wherever the client launched it. Run `artex-cc init` first, and pass `--data` pointing at the directory where you ran it.

If `serve` logs `the engagement in .artex.json does not exist in this database` instead, tools refuse every target. Check first that `ARTEX_PG` or `--pg` names the database the engagement was created in. If it does, the engagement was deleted: run `artex-cc init` for a new one, or point `.artex.json` at another.

## `serve` exits with `invalid approval timeout`

`ARTEX_APPROVAL_TIMEOUT` is longer than `1h`, the longest a chat tool call can wait for approval, or is not a duration such as `5m`. Set it to `1h` or less, in `.env` for Docker, and start `serve` again.

## Chat agents have no `Bash` or `capture_command_output`

`serve` logs why at start. With `chat agents get neither Bash nor capture_command_output`, the `claude` it runs is older than 2.1.295 or its version could not be read: run `claude update` as the user `serve` runs as, then restart `serve`. The Docker image includes a recent enough version, so there [rebuild the image](/docs/getting-started/#upgrade). With `chat agents have no command execution`, `serve` cannot run commands as a separate user: see [Running as an ordinary user](/docs/web-ui/#running-as-an-ordinary-user).

## `migration ... is applied but missing from this binary`

A newer version of ARTEX has migrated this database, and an older one cannot use it. Install the newer version again. To go back to the older one, restore the backups of the database and the data directory from before the [upgrade](/docs/getting-started/#upgrade).

## `serve` does not come up after an upgrade

The first start of a new version updates the database, which can take minutes when it holds hundreds of thousands of assets. The log says when it begins, and a second `serve` logs `waiting for another artex-cc` meanwhile. An MCP client that starts `serve --stdio` can give up and stop it, and since an interrupted update changes nothing, each start begins again. Stop every client and server, run `artex-cc serve` once in a terminal, without `--stdio` but with the database, data directory and `ARTEX_CREDENTIAL_KEY` your client uses, wait until it logs `serving`, then stop it and start your client.

## Logins of an asset are gone after upgrading

Since each engagement has its own assets, logins recorded on an asset that several engagements shared are set aside, as nothing says which of them recorded each one. That includes an engagement you deleted and created again: its logins can be its own, but the asset was first recorded by the deleted one. The upgrade deletes none of them: they stay in the database, and `serve` logs how many there are and which engagements they can belong to. Do not delete those engagements before you have the logins back, since `delete_engagement` also deletes what can belong to no other engagement. `artex-cc assets set-aside` lists them.

If you deleted and created the engagement again, give it back every entry that names it, here engagement 7:

```sh
artex-cc assets set-aside
artex-cc assets set-aside assign --all --task 7 --dry-run
artex-cc assets set-aside assign --all --task 7
```

When the list also names other engagements for an entry, its logins can be theirs, and engagement 7 then gets those too. Look at the entry with `artex-cc assets set-aside show ID --logins` first, and assign only the ones you want by id.

`--all` leaves out entries with `-` under ENGAGEMENTS, which name no engagement: for example assets you had not recorded again before the upgrade, or recorded without an engagement. If they are yours, assign them by id:

```sh
artex-cc assets set-aside assign 11 12 --task 7
```

Look at the list once more before you run `purge --all`, which deletes for good whatever is left. See [`assets set-aside`](/docs/configuration/#assets-set-aside).

## Assets show no company after upgrading

0.14.2 and earlier stored a `company_id` given to `insert_assets` without checking it. After the upgrade such an id is only shown as `unverified_company_id`, so `company_id` queries and `list_companies` counts leave the asset out. The upgrade to 0.16.0 also takes the company off an asset that several engagements shared, in each one that does not name that company itself.

Record the asset again with the company's id. `list_companies` shows it when the engagement names the company already. Otherwise `add_company_scope` with the company's name returns it as `company_id`.

## `invalid credential key`

`ARTEX_CREDENTIAL_KEY` is set but is not valid hex or not 32 bytes. Unset it to skip encryption, or generate a valid key with `openssl rand -hex 32`. See [Credential encryption](/docs/configuration/#credential-encryption). The same error naming `ARTEX_CREDENTIAL_KEY_PREVIOUS` means that key is malformed, the same as `ARTEX_CREDENTIAL_KEY`, or set without it.

## Passwords `cannot be decrypted` after changing `ARTEX_CREDENTIAL_KEY`

Stored passwords and asset logins stay encrypted with the key they were saved under. A password that cannot be read shows a `password_error`, and an asset with such logins an `auth_error`. Set the old key as `ARTEX_CREDENTIAL_KEY_PREVIOUS` and restart `serve`, then [rotate the key](/docs/configuration/#rotating-the-key).

## HTTPS through the proxy fails with certificate errors

The proxy CA is not trusted. Trust `traffic/_ca/mitmproxy-ca-cert.pem` in the data directory using the instructions `artex-cc init` printed, or pass it to the tool directly (for example `curl --cacert`). See [Proxy CA trust](/docs/configuration/#proxy-ca-trust).

## Traffic tools are missing

The `traffic_*` tools, `bind_finding_traffic` and `bind_fact_traffic` are only registered when `serve` runs with `--proxy`. Add `"--proxy", "127.0.0.1:8788"` to the MCP server args.

## `serve` exits with `failed to open traffic proxy`

`serve --proxy` binds the proxy address before it registers any tools, and exits if it cannot listen there. The usual cause is `address already in use`: with `--stdio`, every MCP client session starts its own `serve`, and a config that passes a fixed `--proxy` makes each of them ask for the same address. The error names the address; `ss -ltnp 'sport = :8788'` (Linux) or `lsof -iTCP:8788 -sTCP:LISTEN` shows which process holds it.

Pick the fix by what the sessions share:

- **Several sessions on one engagement:** run one `serve` over HTTP with the proxy, for example `artex-cc serve --listen localhost:9400 --data ./pentest --proxy 127.0.0.1:8788`, and connect every session to `http://localhost:9400/mcp` instead of launching `serve --stdio` per session. One process owns the proxy and the traffic store, and no session depends on another staying up. See [MCP clients](/docs/mcp-clients/#generic-stdio).
- **Different engagements:** give each engagement its own fixed port in its project's MCP config, such as `127.0.0.1:8788` for one and `127.0.0.1:8789` for the next. `--data` defaults to the directory the client launched `serve` in, so a single user-level config with one `--proxy` makes every project compete for the same port, and pointing one project's clients at another project's proxy records its traffic into the wrong engagement's store.
- **Fallback, same `--data` only:** an extra `serve --stdio` can take a throwaway `--proxy 127.0.0.1:0`. It still registers the traffic tools and reads what the process on the fixed port captured, because both share the traffic store under `--data`. Its clients must keep using the fixed port, so its traffic tools only see new traffic while that other process is running. The same applies when the Docker container's main process holds the port.

## `serve` exits with `http server failed` and `address already in use`

Another process holds the `--listen` port, often a second `serve` or a Docker container publishing `9400`. `serve --web` prints its banner before it binds, so the banner can appear just above this error. Find the holder with `ss -ltnp 'sport = :9400'` (Linux) or `lsof -iTCP:9400 -sTCP:LISTEN`, stop it, or pass another `--listen` port.

## `docker compose up` fails with `port is already allocated`

Something on the host already listens on `127.0.0.1:9400` or `127.0.0.1:8788`: a native `serve`, another checkout's compose project, or an older container of this one. `docker ps --filter publish=9400` lists containers that publish the port. Stop the other one, or publish this stack on other host ports with `ARTEX_WEB_PORT` and `ARTEX_PROXY_PORT`, for example `ARTEX_WEB_PORT=19400 ARTEX_PROXY_PORT=18788 docker compose up`. The banner and `web-info` show the ports you choose. `mcp-config.json` keeps the address inside the container (`http://127.0.0.1:9400/mcp`), so change the port in a copy of it you use on the host, and in any MCP client config that points at the old port.

## No banner, or the setup token scrolled away

`docker compose up` on a stack that is already running attaches to it without replaying earlier output, so the banner from its start is not shown, and with `ARTEX_LOG_FORMAT=json` there is none. Print it from the running container:

```sh
docker compose exec artex artex-cc web-info --data /app/data
```

Under Podman, use `podman compose exec` instead. Or search the logs with `docker compose logs artex`. For a native server, run `artex-cc web-info --data DIR` with the server's data directory. The setup token stays the same across restarts until a password is set, so a token from an earlier start still works.

## The banner says "Log in" instead of showing a setup token

The setup token only exists until a web UI password is set. If the `data` volume (or `--data` directory) already has one, for example from an earlier install or run, every start prints `Log in: with the password chosen at first login` instead. Log in on `/login` with that password. If you do not have it, reset it as in [Forgot the web UI password](#forgot-the-web-ui-password). A fresh volume always starts with a setup token.

If nobody you trust chose that password, someone else on the host may have set it while `serve --web` ran without login, which versions 0.7.0 to 0.15.1 allowed. Reset it the same way, which also ends every session, then review the global system prompt, Intercept rules, agents, skills, scope, and the Claude accounts with the default one, since the reset does not undo changes made while the UI was open.

## `docker logs artex` finds no container

The compose project is named `artex-cc`, so the container is `artex-cc-artex-1`, not `artex`. Use `docker compose logs artex` from the checkout, or `docker logs artex-cc-artex-1`.

## Permission denied on `/root/.claude` under SELinux

On Fedora, RHEL and other SELinux hosts, the bind-mounted `~/.claude` keeps its host label, so the container is denied access to it and web UI chat cannot start Claude Code. Start with the SELinux overlay, which relabels the mount with the shared `:z` option:

```sh
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Do not change it to `:Z`: that labels the directory private to one container, and Claude Code on the host then loses access to its own config. The named volumes need no relabeling.

With `-f`, Compose no longer reads `docker-compose.override.yml` by itself. If you have one, for example for a [password file](/docs/web-ui/#password-file), list it last, in every `docker compose` command:

```sh
docker compose -f docker-compose.yml -f docker-compose.selinux.yml -f docker-compose.override.yml up -d
```

The overlay does not relabel a password file. If `serve` cannot read it (`permission denied`), label it on the host with `chcon -t container_file_t ~/.config/artex-cc/web-password`; relabeling the home directory undoes that. We have not tested this step on an SELinux host.

## `serve` refuses to start: `ARTEX_EXEC_EGRESS=... installing the firewall failed`

`ARTEX_EXEC_EGRESS` is set (`docker-compose.yml` sets `scope` by default), so `serve` must install the [executor egress](/docs/web-ui/#executor-egress) firewall, and it could not. `serve` exits rather than run chat agents' commands unrestricted. Common causes:

- The container lacks `CAP_NET_ADMIN`: a compose file of your own, or a `docker run`, without `cap_add: [NET_ADMIN]` (`--cap-add NET_ADMIN`), or a runtime that refuses it, such as some rootless Docker or Podman setups.
- The kernel has no iptables `filter` support (`ip_tables`, or the nftables compatibility modules) available to the container.
- `ip6tables` fails while the container has IPv6 configured beyond `lo` (see below).

Grant the capability where you can. Where you cannot, opt out and run chat agents' commands unrestricted by setting `ARTEX_EXEC_EGRESS=off` in `.env` next to `docker-compose.yml` or in the environment:

```sh
echo ARTEX_EXEC_EGRESS=off >> .env
docker compose up -d
```

Outside Docker, unset `ARTEX_EXEC_EGRESS` or set it to `off`. `cannot restrict executors` instead names another missing requirement, such as `--proxy`, running `serve` as root, or `CAP_SETPCAP`.

When the error comes from `ip6tables-restore` while `iptables-restore` worked, the kernel or container has no usable IPv6 netfilter but does have IPv6 configured beyond `lo`, so `serve` will not leave IPv6 open. Load the `ip6_tables` module (or the nftables equivalents) on the host, or disable IPv6 in the container (`sysctl net.ipv6.conf.all.disable_ipv6=1`, or a Docker network without IPv6); `serve` then restricts IPv4 only.

## `serve` warns that it lacks `CAP_SETPCAP`

`serve` runs as root but without `CAP_SETPCAP`, as under a runtime that drops it while keeping the rest, so it cannot take capabilities out of the bounding set of chat agents' commands and `capture_command_output`. They still run as unprivileged uids, but a setuid or file-capability program could hand them any capability `serve` holds. With `ARTEX_EXEC_EGRESS` off, `serve` warns and runs them with the full bounding set; with it on, `serve` refuses to start, since `CAP_NET_ADMIN` regained that way would undo the restriction. Grant the capability back (`cap_add: [SETPCAP]`, or remove it from `cap_drop`); Docker's default set includes it.

## `serve` refuses to start: `a command could not start under no_new_privs and the socket filter`

With [executor egress](/docs/web-ui/#executor-egress) on, `serve` runs a command that does nothing the way it runs agents' commands, and stops when that fails, since the firewall cannot hold commands without the filter. The error ends with the step that failed. `there is no socket filter for ...` means another processor architecture than amd64 or arm64. `installing the socket filter: ...` means the kernel has no seccomp filters (`CONFIG_SECCOMP_FILTER`) or the container runtime forbids them. Fix that, or set `ARTEX_EXEC_EGRESS=off`, which lifts the egress restriction as well.

## An agent's program fails with `Address family not supported by protocol`, `Socket type not supported`, `Protocol not supported` or `Function not implemented`

With executor egress on, agents' commands can open only the kinds of socket the firewall can check, and cannot run 32-bit programs, which may also just crash (`Trace/breakpoint trap`, `Segmentation fault`). The [list](/docs/web-ui/#executor-egress) is in the web UI docs. Build a 64-bit version of a 32-bit program, and leave out options such as `curl --mptcp`.

## The `artex` container restarts while many agents run commands

`docker-compose.yml` limits the container to 8,192 processes and threads (`pids_limit`), and each conversation may have 1,024. When about seven conversations use all of theirs at once, `serve` cannot start a thread, stops, and Docker restarts it. Raise `pids_limit` if you run that many large scans at the same time.

## `serve` refuses to start: `capture_command_output cannot use the base executor uid`

When `serve` runs as root on Linux, `capture_command_output` runs its commands as the base executor uid (`ARTEX_EXEC_UID`, default `10001`) and, when the last one running ends, kills every process running as that uid that it can signal, in its pid namespace and those below it, so a command's background children cannot outlive it for long, even in namespaces of their own. A child that left the command's process group survives until then, while another capture is still running. `serve` therefore claims the uid at startup and refuses to start when something else might be using it:

- `another serve on this host runs commands as uid 10001; set ARTEX_EXEC_UID to a range of its own for this one`: another `serve` sharing `/run` holds the uid. This is what the [Docker stdio config](/docs/getting-started/#docker) hits without its `-e ARTEX_EXEC_UID=70001 -e ARTEX_EXEC_GID=70001`, since the container's main `serve` holds the default. Give each `serve` a range of its own, such as `ARTEX_EXEC_UID=70001` and `ARTEX_EXEC_GID=70001`, clear of the other's 50000 ids (`10001` to `60000` for the default).
- `uid ... belongs to the account ...`: a user or system account has the uid, in `/etc/passwd` or, where `serve` is built with cgo, any name service such as LDAP. Pick a range no account uses.
- `processes already run as uid ...`: something already runs as the uid. When it is what an earlier `serve` left behind after a crash, kill it (`pkill -KILL -U 10001`, as root, once you have checked the uid is ARTEX's; restarting the container does the same in Docker); otherwise pick another range.
- `locking uid ...: ... read-only file system`: `/run` is not writable, as in a container started with `--read-only`. Mount a tmpfs there (`--tmpfs /run`, or `tmpfs: [/run]` in compose).

Without user namespaces, uids are the same on the host and in every container: the kernel counts the executors' process limit per uid across all of them, and processes in other containers can run as the same uid. Keep the executor range of every `serve` unused host-wide, by accounts, other services and other containers, and give each ARTEX container on a host its own `ARTEX_EXEC_UID`. A `serve` on the host sees containers' processes too, so its sweep kills any process in another container that runs as its base uid, after logging a warning that names one; that is why the range must be unique host-wide.

## Agents' `nmap` shows every port filtered, or `ssh` fails with `Host is unreachable` or `Permission denied`

In Docker, [executor egress](/docs/web-ui/#executor-egress) is `scope` by default, so chat agents' commands reach directly only the in-scope IPs and CIDRs and the addresses in-scope domain names themselves resolve to. A connection to any other address is rejected before it leaves the host: over IPv4 with `Host is unreachable` (or `No route to host`), over IPv6 with `Permission denied` after about a second, and a UDP send with `Operation not permitted`. `nmap` shows the ports as `filtered`, or the host as down without `-Pn`. None of that says anything about the target. Versions up to 0.15.1 answered with `connection refused`, which `nmap` shows as `closed`, so check their "all ports closed" results for hosts outside those addresses again. With no scope rules nothing is reachable beyond the proxy, and a `*.example.com` rule covers `example.com` alone. Add the target's IP or a CIDR to the scope; it takes effect within 30 seconds. A domain rule also never opens an address internal to the ARTEX host (loopback, link-local, multicast, the host's own addresses or the database's) and writes an `egress.scope_internal_address` alert instead; an IP or CIDR rule for that address opens it. HTTP and HTTPS through the proxy reach any host regardless, apart from the [internal destinations](#the-proxy-answers-403-with-artex-recording-proxy-refused) it refuses. To lift the restriction, set `ARTEX_EXEC_EGRESS=off` in `.env`.

## The proxy answers `403` with `ARTEX recording proxy refused`

The recording proxy does not relay to destinations internal to ARTEX: the database `ARTEX_PG` names, the server's own listen ports on loopback and its own addresses, and link-local and cloud metadata addresses such as `169.254.169.254` and `100.100.100.200` ([full list](/docs/web-ui/#cloud-metadata-addresses)). A target at such an address that is really in scope goes through once its IP or a CIDR is in the scope; the database and the server's own listeners never do. To test a service on the same host, give it a port that `serve` does not listen on. A browser or tool that uses the recording proxy for every host must exempt `localhost` to open the web UI. An Anthropic API gateway at a link-local address goes through once `ANTHROPIC_BASE_URL` or `ARTEX_ANTHROPIC_HOSTS` names it. Each refusal writes an `egress.proxy_refused` alert to `agent.jsonl`, at most one a minute for the same reason, address and client. See [Executor egress](/docs/web-ui/#executor-egress).

A `502` with `ARTEX recording proxy could not resolve` means the proxy could not look up the name to check it, so it did not connect. Check DNS on the `serve` host.

## The proxy answers `502` with `ARTEX recording proxy: the request to ... failed`

The target closed the connection, or sent an answer that the proxy cannot read, and the text ends with the reason. The request is not recorded, and the next one to the host is tried and recorded as usual. The proxy is stricter than `curl` or a browser: a target that always sends such an answer, for example one with `Transfer-Encoding: identity`, cannot be tested through it. Start `serve` with the [SOCKS5 listener](/docs/configuration/#socks5-listener), which is off by default, and send those requests through it, as in `curl --proxy socks5h://127.0.0.1:1080 URL`. It relays any answer and records the bytes of the connection, which for HTTPS are the encrypted ones, so keep the output as evidence with `capture_command_output`. `curl` itself refuses some answers, such as a header line without a colon; those need a client that shows the raw bytes. A `502` without a text means that the proxy could not connect to the target, or that the request had a body of 5 MiB or more.

## Agents' commands fail behind a VPN, or a firewall rule of yours blocks them

[Executor egress](/docs/web-ui/#executor-egress) returns the traffic it allows to the rest of `OUTPUT` instead of accepting it, so a rule of yours or of a VPN container whose network namespace `artex` shares (`network_mode: "container:<vpn>"`) can still block it. That is intended: a VPN kill switch keeps covering executors' traffic while the tunnel is down. When commands fail with the tunnel up, check that the VPN container's rules let out the container's traffic to the targets and to the nameservers in `/etc/resolv.conf` (`iptables -S OUTPUT` in the VPN container), and that `artex` was restarted after the VPN container was last recreated. A VPN on the host needs nothing of this.

## `serve` stops with `executors' egress can no longer be restricted`

Something in the container's network namespace removed or changed the [executor egress](/docs/web-ui/#executor-egress) firewall and `serve` could not put it back within three attempts, usually because `iptables-restore` itself failed, or `iptables -S` failed in three checks in a row (the error names why). `serve` stops rather than let executors out unrestricted, and the agent audit stream has an `egress.firewall_lost` alert. Find what rewrites the firewall, such as a VPN container sharing the namespace, and check that `iptables -S` and `iptables-restore` work in the container, in version 1.6.2 or later. A warning `the executor egress firewall was changed ... and has been put back` means the same happened but the repair worked; it is worth finding the cause, since executors may be unrestricted for up to about 5 seconds each time, and an `egress.firewall_contested` alert means it happens over and over, so executors are unrestricted for part of every check interval until you stop the cause.

## Agents' `nmap` SYN scans fail with `requires root privileges`, or ARP discovery misses hosts

With [executor egress](/docs/web-ui/#executor-egress) on, the Docker default, chat agents' commands and `capture_command_output` run with `no_new_privs`, so `nmap` never gets its raw-socket capability: packet sockets bypass the firewall, and raw scans need one to read replies. SYN (`-sS`), UDP (`-sU`) and OS (`-O`) scans are refused with "You requested a scan type which requires root privileges"; `--send-ip` does not help, and `--privileged` fails opening a raw or packet socket. ARP discovery of a LAN is not refused but skipped: `-sn` and `-PR` fall back to TCP connects to ports 80 and 443, which find a host only when it answers on one of them, open or closed, so hosts that drop both are missed. Use a connect scan (`-sT`) and `-sn` against in-scope addresses, or `ping`, which uses an unprivileged ICMP socket where `net.ipv4.ping_group_range` allows it, as in Docker. For raw scans and ARP discovery, set `ARTEX_EXEC_EGRESS=off` in `.env`, which lifts the egress restriction as well.

## Agents cannot reach a lab on the Docker host

From inside the container, `localhost` is the container. Use `host.docker.internal`, which `docker-compose.yml` maps to the host, and add it to the engagement scope, since the scope check treats it like any other target. The lab must listen on an address the Docker bridge can reach (not only `127.0.0.1`), and the host firewall must allow it.

## `[artex] WARNING: stale image` at start

The checkout was updated but the `artex` image was not rebuilt, so the container still runs the binary built from the older checkout. `docker-compose.yml` compares the release in the checkout's `docker/image-stamp.env` with the copy baked into the image, and an image built before the stamp existed shows `an unknown version`. An older binary can silently ignore settings the compose file passes, for example `ARTEX_EXEC_EGRESS`, which binaries older than 0.11.0 do not know, so chat agents' commands would run unrestricted. [Back up](/docs/getting-started/#upgrade) the database and the data directory, then rebuild the image:

```sh
docker compose up --build
```

## `artex` cannot log in to PostgreSQL after upgrading Docker

The compose stack now generates the database password, and replaces the old fixed one on the first start after upgrading (see [Docker database password](/docs/configuration/#docker-database-password)). If `artex` exits with `failed to open store` and `password authentication failed`, check that both services run from the new `docker-compose.yml` and mount the `secrets` volume (`docker compose up -d`, not a restart of old containers), and look for `setting a generated password ... failed` in `docker compose logs postgres`. A Docker stdio MCP config that passes `--pg` with the old password needs that argument removed, and an `ARTEX_PG` in `.env` that carries it needs the password removed.

## Docker starts with an empty engagement after upgrading

`docker-compose.yml` now names its project `artex-cc`. Earlier versions took the project name from the checkout's folder, so an existing stack kept its database and data in volumes named after that folder (for example `cc-artex_pgdata` and `cc-artex_data`), and the new `artex-cc_*` volumes start empty. The old volumes are still there: `docker volume ls`. Either keep using them by starting with the old project name:

```sh
COMPOSE_PROJECT_NAME=<old-folder> docker compose up -d
```

or copy them into the new names once, with the stack stopped:

```sh
docker compose -p <old-folder> down
for v in pgdata data; do
  docker volume create artex-cc_$v
  docker run --rm -v <old-folder>_$v:/from -v artex-cc_$v:/to alpine sh -c 'cp -a /from/. /to/'
done
docker compose up -d
```

`<old-folder>` is the checkout folder's name in lowercase. Remove the old volumes with `docker volume rm` once the new stack works.

## Setup fails with `invalid setup token`

The token is not the one this server accepts. Use the token from the latest banner or `web-info`, or open its **First login** link, which fills it in. If a password has already been set, there is no setup token anymore: log in on `/login` instead. Each data directory has its own token, so a token from another checkout or volume does not work.

## Forgot the web UI password

Set a new one with `artex-cc web-password --data DIR`, as the user `serve` runs as. It works at once, without a restart, and every existing session ends. With Docker:

```sh
docker compose exec artex artex-cc web-password --data /app/data
```

It asks for the password twice, or reads it from stdin (`docker compose exec -T`). When the password comes from a [password file](/docs/web-ui/#password-file), change that file and restart instead.

## `serve` refuses to start: `ARTEX_WEB_PASSWORD_FILE`

The [password file](/docs/web-ui/#password-file) cannot be used, and `serve` does not start without the password you declared. The message says why:

- **`no such file or directory` or `is not a regular file`:** the path must exist inside the container. When the host file of a bind mount is missing, Docker can create a directory in its place: remove it and create the file.
- **`the directory ... has mode ...`:** others can write to a directory on the way to the file, or to a symbolic link's target. Run `chmod go-w` on it, or move the file.
- **`is directly in ...`:** everyone can create files in that directory, such as `/tmp`. Move the file to a directory of its own.
- **`has mode ...`:** run `chmod 600` on the file on the host. A Compose secret that comes from `environment:` instead of a file needs `mode: 0400`.
- **`belongs to uid ...`:** the file, or a directory or link on the way to it, belongs to one of the ids agents' commands run as or, when `serve` is not root, to another user. Change the owner, or move the range with `ARTEX_EXEC_UID`.
- **`agents' commands can read ...`:** the file system does not enforce the mode. Use a secret from `environment:` with `mode: 0400`, which Compose copies into the container.
- **`looks like a bcrypt hash but is not a valid one`:** the file must hold the 60 characters of the hash and nothing else, without the `user:` that `htpasswd` prints before it.
- **`looks like a password hash other than bcrypt`:** make one with `artex-cc web-password --hash` or `htpasswd -B`.

If `serve` starts but ignores the file, and the banner does not name it, the variable did not reach the server. With `-f` options, Compose reads `docker-compose.override.yml` only when you list it as well.

## Rotating the MCP bearer token

With `--web`, the `/mcp` bearer is generated once and kept in `mcp-token` in the data directory. To replace it, delete that file and restart, then update every MCP client config with the new value from `mcp-config.json`:

```sh
docker compose exec artex rm /app/data/mcp-token
docker compose restart artex
docker compose exec artex cat /app/data/mcp-config.json
```

To use a token you choose, set `ARTEX_MCP_TOKEN` for `serve` (compose passes it through, for example `ARTEX_MCP_TOKEN=$(openssl rand -hex 32) docker compose up -d`). It takes precedence over `mcp-token` but does not overwrite it, so unsetting it later brings back the stored token.

## The server never appears in my MCP client

Run the exact command and args from the client config in a terminal to see the error. Editors launched from a desktop menu often do not inherit your shell `PATH`, so use an absolute path for `command`. See [MCP clients](/docs/mcp-clients/#troubleshooting).

## HTTP clients get `401` from `/mcp`

With `--web` (which the Docker image uses), `/mcp` requires `Authorization: Bearer <token>`. The token stays the same across restarts unless `mcp-token` in the data directory was deleted or `ARTEX_MCP_TOKEN` changed; read the current one from `mcp-config.json` in the data directory:

```sh
docker compose exec artex cat /app/data/mcp-config.json
```

Without `--web`, `/mcp` requires the bearer token only when `ARTEX_MCP_TOKEN` is set on the server, which `serve` as root on Linux requires; send that value. See [MCP clients](/docs/mcp-clients/#generic-stdio).

A rejected `X-Artex-Identity` header gets `400` with the reason in the body, not `401`. See [When a token is rejected](/docs/mcp-clients/#when-a-token-is-rejected).

## `serve` refuses to start: `is not a loopback address, so /mcp needs a bearer token`

`--listen` (or `ARTEX_LISTEN`) is an address other than `localhost`, `127.0.0.0/8` or `[::1]`, such as `:9400` or `0.0.0.0:9400`, and the server runs without `--web`. Set `ARTEX_MCP_TOKEN` (for example `export ARTEX_MCP_TOKEN=$(openssl rand -hex 32)`) and send it as `Authorization: Bearer <token>`, or listen on `localhost`.

## HTTP requests get `421` with `host not allowed`

A request that arrives on a loopback address must carry a `Host` of `localhost`, a loopback IP or a host listed with `--allowed-host` (or `ARTEX_ALLOWED_HOSTS`), so a DNS-rebinding web page cannot reach the server. A reverse proxy on the same host that forwards the original `Host` header, or a hostname that resolves to `127.0.0.1`, gets 421 unless that host is listed. Point the client at `localhost` or `127.0.0.1`, or list the public name; see [Behind a reverse proxy](/docs/web-ui/#behind-a-reverse-proxy). `X-Forwarded-Host` is not consulted. Connections on other local addresses are not affected.

## Web UI writes get `403` with `cross-origin request refused`

A browser write (POST, PUT, PATCH, DELETE) must come from an `Origin` that matches the request's `Host` or is listed with `--allowed-host`, and must not carry `Sec-Fetch-Site: cross-site` or `same-site`. A reverse proxy that rewrites `Host` to `localhost` makes every write from the public name fail this check, while page loads keep working. Start `serve` with `--allowed-host` set to the name in the browser's address bar, or have the proxy forward the original `Host` and list it. See [Behind a reverse proxy](/docs/web-ui/#behind-a-reverse-proxy).

A read (GET) gets the same `403` when it carries `Sec-Fetch-Site: cross-site` or `same-site`, which a browser sends when a page of another site, or a login page in front of ARTEX, leads to an `/api/` address. Open the address from the web UI or the address bar. Links to the pages of the web UI work from anywhere.

## `serve` refuses to start: `serve runs as root on Linux, so capture_command_output runs commands on this host as executor users`

`serve` runs as root on Linux over HTTP without `--web`. `capture_command_output` then runs commands as an unprivileged executor user, which can connect to a loopback listener as well as anything else on the host, so `/mcp` must not be open there. Set `ARTEX_MCP_TOKEN` (for example `export ARTEX_MCP_TOKEN=$(openssl rand -hex 32)`) and send it as `Authorization: Bearer <token>`, run `serve` as an ordinary user, or use `--stdio`. With `--web`, `/mcp` already requires a token and the web UI requires a password for the same reason.

## The web UI asks for a password on `localhost`

A loopback listener requires password login when agents' commands run on the same host: when `serve` runs as root on Linux, where `capture_command_output` and the chat shell run commands as executor users, or when `ARTEX_CHAT_SHELL=on`. Those commands can reach the loopback listener, so an open UI would let them change the scope or approve their own work. Set a password with the setup token from the startup banner, as in [Authentication](/docs/web-ui/#authentication).

## The `artex` container warns that `ARTEX_PG carries the old default password`

`.env` sets `ARTEX_PG` with the password `ccartex`, which the `postgres` service replaced with a generated one on upgrade, and a password in `ARTEX_PG` overrides the `pgpass` file the generated one is in. Remove `ARTEX_PG` from `.env`, or the `:ccartex` from it, and run `docker compose up -d`. See [Docker database password](/docs/configuration/#docker-database-password).

## `serve --stdio` refuses to start: `--allowed-host (or ARTEX_ALLOWED_HOSTS) needs an HTTP transport`

`ARTEX_ALLOWED_HOSTS` is set in the environment, often exported from a shell profile for an HTTP server, and stdio MCP clients inherit it. Unset it for stdio configs (for example `"env": {"ARTEX_ALLOWED_HOSTS": ""}` in the MCP server entry), or set it only in the environment of the HTTP `serve`. In the [stdio config for Docker](/docs/getting-started/#docker), where the command inherits it from the container, add `"-e", "ARTEX_ALLOWED_HOSTS="` before `"artex"`.

## Login does not stick over plain HTTP

The password is accepted, but the next page asks for it again. The session cookie is marked `Secure` and the browser reached the UI over plain HTTP, such as `http://<lan-ip>:9400`, so it drops the cookie. The fix depends on why the cookie is `Secure`:

- **You set `ARTEX_COOKIE_SECURE=true`:** unset it.
- **Allowed hosts are set** (`--allowed-host` or `ARTEX_ALLOWED_HOSTS`): reach the UI through the HTTPS reverse proxy host, such as `https://artex.example.com`, not the LAN IP or plain HTTP.

## A chat shows `Refused`

The model declined a request and no other model answered it. This comes from the model's provider, not from ARTEX's scope or Intercept rules, and the same model may decline later messages while the request is in the conversation. Pick another model in the composer, start a new conversation, or apply to the provider's access program; see [Refused requests](/docs/web-ui/#refused-requests).

## Claude repeats work or forgets what it did

Make sure it calls `graph_overview` at the start of each planning cycle. Clients that do not read MCP resources (Zed, for example) never receive the `artex://engagement` workflow guide, so start the conversation with "call `graph_overview`".

## `graph_overview` keeps showing `unowned_target_changes`

A change to a target was recorded but nobody holds a live claim on restoring it, usually because the agent that made it was killed or its claim lapsed during long shell work. The notice repeats, in its compact form, until each listed change is restored or owned again. Have an agent `start_intent` the change's intent (the takeover result lists the inherited changes with their baselines and backups), or `start_intent` one of its own intents with `adopt_changes`, restore each resource to its baseline and call `record_target_restore`. A change listed under `over_threshold` has gone longer than `ARTEX_UNOWNED_CHANGE_THRESHOLD` (default 10 minutes) without an owner; if your `/loop` runs slower than every 5 minutes, raise the threshold to about two loop intervals.

## Still stuck

Run `serve` with `--debug` for verbose logs, and open an issue on [GitHub](https://github.com/SREsAreHumanToo/ARTEX-CC/issues) with the output. For questions, use [Discussions](https://github.com/SREsAreHumanToo/ARTEX-CC/discussions).
