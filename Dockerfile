# syntax=docker/dockerfile:1
#
# Multi-stage build for ARTEX. Frontend is built in a Node stage, then
# embedded into the Go binary via go:embed.

# -------------------------------------------------------------- frontend ---
FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ .
RUN npm run build

# --------------------------------------------------------------- builder ---
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend /src/web/dist /src/web/dist
ARG TARGETOS
ARG TARGETARCH
ARG ARTEX_VERSION=dev
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${ARTEX_VERSION}" \
      -o /out/artex-cc ./cmd/artex-cc

# --------------------------------------------------------------- runtime ---
FROM alpine:3.21
LABEL org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/SREsAreHumanToo/ARTEX-CC"
# Claude Code's Bash tool needs bash; chat agents run their commands with it.
# iptables installs the executor firewall ARTEX_EXEC_EGRESS asks for.
# tini reaps the orphans executors leave, which would otherwise stay zombies
# under serve and count toward the executors' process limit.
# Bump with --build-arg or here, to a version from
# `npm view @anthropic-ai/claude-code version`.
ARG CLAUDE_CODE_VERSION=2.1.354
RUN apk add --no-cache ca-certificates nodejs npm bash iproute2 iptables ip6tables tini \
    && npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
    && npm cache clean --force
# --------------------------------------------------------- pentest tools ---
# nmap, ldapsearch, smbclient, rpcclient, curl, wget, john, netcat, socat,
# ssh, dig, impacket, bloodhound-python, evil-winrm, nuclei, ffuf.
# Set --build-arg PENTEST_TOOLS=0 to skip this layer.
# Python packages install from docker/requirements.txt, a hashed lock; to
# change them, edit docker/requirements.in and run `make docker-requirements`.
# To bump nuclei or ffuf, set the version and copy the linux_amd64 and
# linux_arm64 SHA-256 from that release's *_checksums.txt.
ARG PENTEST_TOOLS=1
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG FFUF_VERSION=2.1.0
ARG FFUF_SHA256_AMD64=fc2c82736c14dcbea4daf3d3cf3878c1c4773008ba45c2bc0fceba7d17b40bb5
ARG FFUF_SHA256_ARM64=6ae920d09d5202762fca21967a460c6fb88135bdfa806bee4d3d2c430dcedeea
COPY docker/requirements.txt /tmp/requirements.txt
RUN set -eux; \
    if [ "${PENTEST_TOOLS}" != "1" ]; then exit 0; fi; \
    apk add --no-cache --virtual .pentest-build-deps \
        gcc g++ musl-dev make \
        python3-dev ruby-dev \
        libffi-dev openssl-dev \
        krb5-dev linux-headers \
        readline-dev \
        unzip \
        libcap-utils \
    && apk add --no-cache \
        python3 py3-pip \
        ruby \
        nmap nmap-scripts \
        openldap-clients \
        samba-client \
        curl wget \
        john \
        netcat-openbsd socat \
        openssh-client \
        bind-tools \
        libffi krb5-libs \
    && pip install --break-system-packages --no-cache-dir \
        --require-hashes -r /tmp/requirements.txt \
    && gem install --no-document evil-winrm \
    && case "$(apk --print-arch)" in \
         x86_64) NUCLEI_SHA256="$NUCLEI_SHA256_AMD64" FFUF_SHA256="$FFUF_SHA256_AMD64" DLARCH=amd64;; \
         aarch64) NUCLEI_SHA256="$NUCLEI_SHA256_ARM64" FFUF_SHA256="$FFUF_SHA256_ARM64" DLARCH=arm64;; \
         *) echo "no pinned nuclei/ffuf checksums for $(apk --print-arch)" >&2; exit 1;; \
       esac \
    && wget -qO /tmp/nuclei.zip \
         "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${DLARCH}.zip" \
    && wget -qO /tmp/ffuf.tar.gz \
         "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${DLARCH}.tar.gz" \
    && printf '%s  %s\n' "$NUCLEI_SHA256" /tmp/nuclei.zip "$FFUF_SHA256" /tmp/ffuf.tar.gz \
       | sha256sum -c - \
    && unzip -oq /tmp/nuclei.zip nuclei -d /usr/local/bin \
    && chmod +x /usr/local/bin/nuclei \
    && tar -xzf /tmp/ffuf.tar.gz -C /usr/local/bin ffuf \
    && chmod +x /usr/local/bin/ffuf \
    && setcap cap_net_raw+eip /usr/bin/nmap \
    && apk del .pentest-build-deps \
    && rm -rf /root/.cache /root/.cargo /tmp/*
# Executors run Python with PYTHONPYCACHEPREFIX here, so it never reads a
# __pycache__ a target archive ships; prebuilding the system modules keeps it
# from compiling them on every start. compileall's -j workers do not inherit
# -X pycache_prefix, so it runs in one process.
RUN if command -v python3 >/dev/null; then \
      python3 -X pycache_prefix=/usr/local/lib/artex-pycache -m compileall -q \
        $(python3 -c 'import sysconfig; print(" ".join(sorted({sysconfig.get_path(p) for p in ("stdlib", "platstdlib", "purelib", "platlib")})))'); \
    fi

WORKDIR /app
COPY --from=build /out/artex-cc /app/artex-cc
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
COPY docker/image-stamp.env /app/image-stamp.env
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /app/
COPY wordlists/*.txt /opt/wordlists/
RUN chmod +x /app/artex-cc /app/docker-entrypoint.sh \
    && chmod -R a+rX,go-w /opt/wordlists \
    && ln -s /app/artex-cc /usr/local/bin/artex-cc
# Where the startup banner and web-info say to connect; compose overrides
# these when it publishes other host ports. ARTEX_EXEC_ACCOUNTS gives each
# chat conversation's executor uid a passwd entry, which ssh needs.
# ARTEX_CONTAINER=1 tells web-info it runs in this image, so it shows the
# egress line; web-info and the serve banner show the compose hint.
ENV ARTEX_CONTAINER=1 \
    ARTEX_PUBLIC_URL=http://localhost:9400 \
    ARTEX_PUBLIC_PROXY=localhost:8788 \
    ARTEX_EXEC_ACCOUNTS=1 \
    NMAP_PRIVILEGED=1
VOLUME ["/app/data"]
EXPOSE 9400 8788
ENTRYPOINT ["/sbin/tini", "-s", "--", "/app/docker-entrypoint.sh"]
