# ── stage 1: build ───────────────────────────────────────────────────────────
FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

WORKDIR /src
ENV CGO_ENABLED=0

COPY go.mod go.sum ./
RUN go mod download

COPY . .
# GIT_SHA is injected so an artefact can be traced to its tree. Without it the
# binary carried only a hand-maintained AppVersion, so every commit between two
# releases produced an indistinguishable binary (SECURE-BLD-02).
ARG GIT_SHA=unknown
RUN go build -trimpath \
    -ldflags="-s -w -X github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/config.GitCommit=${GIT_SHA}" \
    -o /bin/server ./cmd/server
# spm, the API from a terminal (internal/cli): `docker compose exec backend spm`.
RUN go build -trimpath \
    -ldflags="-s -w -X github.com/fabriziosalmi/secure-proxy-manager/backend-go/internal/config.GitCommit=${GIT_SHA}" \
    -o /bin/spm ./cmd/spm

# ── stage 2: runtime ──────────────────────────────────────────────────────────
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# docker-cli was removed: no Go code invokes it, the compose files do not mount
# /var/run/docker.sock into this container, and shipping a host-root-equivalent
# client for a capability the service does not have pre-installs an escalation
# path for any future change that mounts the socket (SECURE-BLD-01).
# Distribution packages are installed without a version constraint. That is a
# deliberate trade-off: pinning an exact apk/apt version breaks the build the
# moment the repository rotates it, which for a project that rebuilds on every
# release costs more than it buys. The consequence is accepted and bounded —
# a rebuild of a tagged release resolves different package versions than the
# one that was published and signed, so a rebuild cannot be used to verify the
# original (SECURE-BLD-03).
#
# Where a package DOES carry security weight the version is asserted after
# install instead: see proxy/Dockerfile, which fails the build if squid-openssl
# is older than its CVE floor.
# Version floors for packages the published alpine:3.24.4 lags on, so the build
# fails rather than ships if the fixed package is gone: busybox, busybox-binsh
# and ssl_client (CVE-2026-140044, the base ships 1.37.0-r31) and libcrypto3 and
# libssl3 (CVE-2026-107494 and CVE-2026-124709, the base ships 3.5.9-r0). Found
# by the v3.45.1 release dry run.
RUN apk add --no-cache ca-certificates 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0'

COPY --from=builder /bin/server /server
COPY --from=builder /bin/spm /usr/local/bin/spm

RUN mkdir -p /data /config /logs

EXPOSE 5000
# Runs as root, like the sibling proxy/dns/waf containers. The intended
# deployment target is nested/unprivileged LXC (Proxmox), where:
#   - bind-mounted ./data and ./config are owned by the host's root and are
#     not writable by an unprivileged UID, so a non-root server cannot create
#     the SQLite DB or the encryption key;
#   - dropping privileges via su-exec/gosu fails ("setgroups: Operation not
#     permitted") because CAP_SETGID is unavailable;
# (The docker.sock clause that used to be listed here is gone: the socket is
# not mounted into this container and no code calls the Docker API.)
# Running as root is the reliable, portable choice here; harden with
# userns-remap at the daemon level if a non-root server is required.
ENTRYPOINT ["/server"]
