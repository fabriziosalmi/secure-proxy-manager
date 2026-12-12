# Pin: alpine 3.21.3
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# Version floors for packages the published alpine:3.24.4 lags on, so the build
# fails rather than ships if the fixed package is gone: busybox, busybox-binsh
# and ssl_client (CVE-2026-140044, the base ships 1.37.0-r31) and libcrypto3 and
# libssl3 (CVE-2026-107494 and CVE-2026-124709, the base ships 3.5.9-r0). Found
# by the v3.45.1 release dry run.
RUN apk --no-cache add dnsmasq bind-tools 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0'

# Base config
COPY dnsmasq.conf /etc/dnsmasq.conf

# Blocklist dir — backend writes dnsmasq-blocklist.conf here on reload
RUN mkdir -p /config/dnsmasq.d

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 53/udp 53/tcp

# Resolve an external name (exercises upstream forwarding, not just liveness).
# retries=6 tolerates a transient upstream blip before marking unhealthy.
HEALTHCHECK --interval=10s --timeout=3s --retries=6 \
    CMD nslookup -timeout=2 cloudflare.com 127.0.0.1 > /dev/null 2>&1 || exit 1

# Stays root: dnsmasq must keep CAP_DAC_OVERRIDE to write its query log on the shared ./logs mount, which a different UID owns (see entrypoint.sh).
ENTRYPOINT ["/entrypoint.sh"]
