# Pin: golang 1.27.3 alpine (2026-10)
FROM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# GIT_SHA is injected so a running WAF can say which commit it was built from
# (/health and waf_build_info); -trimpath keeps the builder's paths out of the
# binary. Same treatment as the backend image.
ARG GIT_SHA=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.GitCommit=${GIT_SHA}" \
    -o waf-server .

# Pin: alpine 3.21.3 (2025-03)
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# Version floors for packages the published alpine:3.24.4 lags on, so the build
# fails rather than ships if the fixed package is gone: busybox, busybox-binsh
# and ssl_client (CVE-2026-140044, the base ships 1.37.0-r31) and libcrypto3 and
# libssl3 (CVE-2026-107494 and CVE-2026-124709, the base ships 3.5.9-r0). Found
# by the v3.45.1 release dry run.
RUN apk --no-cache add ca-certificates tzdata 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0' \
    && addgroup -g 1000 waf && adduser -u 1000 -G waf -s /bin/sh -D waf

WORKDIR /app
# The binary stays root's, mode 0755: the waf user runs it and cannot rewrite
# it. A chown here would also store a second full copy of it in its own layer.
COPY --from=builder /app/waf-server .

# Persistent, writable sink for the traffic feature log (issue #112). Created
# owned by waf so that when the empty `waf-traffic` named volume is first mounted
# here, Docker seeds it with waf:waf ownership — writable by the non-root process
# even under a read_only root filesystem, and surviving restarts (unlike the
# /tmp tmpfs fallback). WAF_TRAFFIC_LOG_PATH points the logger at this dir.
RUN mkdir -p /var/lib/waf && chown waf:waf /var/lib/waf

USER waf

EXPOSE 1344
EXPOSE 8080

CMD ["./waf-server"]
