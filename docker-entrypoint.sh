#!/bin/sh
set -eu

# init and serve read ARTEX_PG from the environment rather than --pg, so a
# password in it stays out of their command lines, which every user in the
# container can read.
: "${ARTEX_PG:?ARTEX_PG must be set}"

# Before the compose stack generated its database password, ARTEX_PG in .env
# could carry the old fixed one. A password in ARTEX_PG overrides PGPASSFILE.
old_password=
case "$ARTEX_PG" in
*://ccartex:ccartex@postgres | *://ccartex:ccartex@postgres[:/?]*) old_password=1 ;;
*://*@postgres[:/?]*[?\&]password=ccartex | *://*@postgres[:/?]*[?\&]password=ccartex\&*) old_password=1 ;;
*host=postgres | *"host=postgres "* | *host=\'postgres\'*)
    case " $ARTEX_PG " in
    *" password=ccartex "* | *" password='ccartex' "*) old_password=1 ;;
    esac
    ;;
esac
if [ -n "$old_password" ]; then
    echo "[artex] warning: ARTEX_PG carries the old default password ccartex, which the postgres service replaces on upgrade. Remove ARTEX_PG from .env, or the password from it, so ARTEX reads the generated one from ${PGPASSFILE:-its pgpass file}." >&2
fi

# First-run initialization: create an engagement if none exists. Its output
# describes a host stdio setup; the banner serve prints covers Docker.
# Retries handle the case where PG is still starting (standalone docker run
# without compose healthchecks). A full disk could leave the file empty in
# earlier versions. One with content that serve cannot read stops the start.
if [ ! -s /app/data/.artex.json ]; then
    if [ -f /app/data/.artex.json ]; then
        echo "[artex] .artex.json is empty, creating a new engagement. Earlier ones, if any, are still in the database."
    else
        echo "[artex] first run, initializing engagement..."
    fi
    i=0
    while [ "$i" -lt 30 ]; do
        if /app/artex-cc init \
            --data /app/data \
            --goal "${ARTEX_GOAL:-Pentest engagement}" >/dev/null 2>&1; then
            break
        fi
        sleep 1
        i=$((i + 1))
    done
    if [ ! -s /app/data/.artex.json ]; then
        echo "[artex] failed to initialize after 30s" >&2
        exit 1
    fi
    echo "[artex] engagement initialized"
fi

# The proxy listens on every container interface so the published port
# reaches it, so clients from outside the container must send credentials.
# Unless ARTEX_PROXY_AUTH is set, they are generated once and kept in the
# data volume.
if [ -z "${ARTEX_PROXY_AUTH:-}" ]; then
    if [ ! -s /app/data/proxy-auth ]; then
        (umask 077 && printf 'artex:%s\n' "$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)" >/app/data/proxy-auth)
    fi
    ARTEX_PROXY_AUTH="$(cat /app/data/proxy-auth)"
    export ARTEX_PROXY_AUTH
fi

exec /app/artex-cc serve \
    --listen :9400 \
    --data /app/data \
    --proxy "${ARTEX_PROXY:-0.0.0.0:8788}" \
    --web \
    "$@"
