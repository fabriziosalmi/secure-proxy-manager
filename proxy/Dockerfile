# Pin: ubuntu 26.04 (resolute)
FROM ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db

# The Ubuntu 26.04 base ships /usr/bin/pebble, Canonical's service manager,
# outside any dpkg package. Nothing here uses it (supervisord runs the
# processes), and it is a Go binary with its own stdlib: the release scan found
# four fixable HIGH stdlib advisories in it (Go 1.26.7), in an image whose own
# code has none. Removed, and the build fails if a base update brings it back
# somewhere else.
RUN rm -f /usr/bin/pebble && ! command -v pebble

# Squid ships from the Ubuntu security pocket, so the package REVISION (here
# 7.2-2ubuntu2.2), not the upstream "7.2", is what carries CVE fixes.
#
# SQUID_MIN_VERSION is the floor the build will accept. The post-install check
# below fails the build if the installed squid is older — so an unpatched proxy
# image can never be published. Bump it whenever the release in FROM ships a new
# Squid CVE fix.
#   7.2-2ubuntu2.2 = resolute-security; its changelog lists CVE-2026-47729
#   (Squidbleed, FTP-gateway out-of-bounds read) and CVE-2026-50012.
#
# The floor is only meaningful for the Ubuntu release it was written for: dpkg
# orders by upstream version first, so a floor from an older release (the
# previous 5.9-0ubuntu0.22.04.7) is below anything a newer release ships and the
# check can never fail. SQUID_FLOOR_FOR names that release; the build refuses to
# run if the base image is a different one, and scripts/check-image-pins.sh
# compares it with the FROM line without building anything.

# APT_REFRESH busts the apt layer cache. Buildx/GHA cache would otherwise reuse a
# stale apt layer and reinstall the OLD squid even after Ubuntu publishes a fix;
# CI passes a changing value so each publish re-pulls the security index.
ARG SQUID_FLOOR_FOR=26.04
ARG SQUID_MIN_VERSION=7.2-2ubuntu2.2
ARG APT_REFRESH=2026-11-05
# apt and libapt-pkg7.0: the Ubuntu 26.04 base ships 3.2.0 (CVE-2026-109518,
# HIGH); the security pocket has 3.2.1ubuntu0.1. Installed explicitly, with a
# floor, so the build fails rather than ships if the base or the mirror lags.
ARG APT_MIN_VERSION=3.2.1ubuntu0.1
# libc6, libc-bin and libc-gconv-modules-extra: the base ships 2.43-2ubuntu2.4
# (CVE-2026-136270, HIGH); the security pocket has 2.43-2ubuntu2.8. Found by the
# v3.45.1 release dry run.
ARG LIBC_MIN_VERSION=2.43-2ubuntu2.8

RUN . /etc/os-release && if [ "$VERSION_ID" != "$SQUID_FLOOR_FOR" ]; then \
      echo "FATAL: SQUID_MIN_VERSION was written for Ubuntu $SQUID_FLOOR_FOR but this image is $VERSION_ID - update the floor for the new release before building"; \
      exit 1; \
    fi

RUN echo "Acquire::http::Pipeline-Depth 0;" > /etc/apt/apt.conf.d/99fixbadproxy && \
    echo "Acquire::http::No-Cache true;" >> /etc/apt/apt.conf.d/99fixbadproxy && \
    echo "Acquire::BrokenProxy true;" >> /etc/apt/apt.conf.d/99fixbadproxy && \
    rm -rf /var/lib/apt/lists/* && \
    apt-get update && \
    apt-get install -y --fix-missing \
    apt \
    libapt-pkg7.0 \
    libc6 \
    libc-bin \
    libc-gconv-modules-extra \
    squid-openssl \
    squid-common \
    iproute2 \
    iptables \
    net-tools \
    procps \
    curl \
    openssl \
    supervisor \
    && squid_v="$(dpkg-query -W -f='${Version}' squid-openssl)" \
    && echo "squid-openssl installed: $squid_v (require >= $SQUID_MIN_VERSION)" \
    && if ! dpkg --compare-versions "$squid_v" ge "$SQUID_MIN_VERSION"; then \
         echo "FATAL: squid-openssl $squid_v is older than $SQUID_MIN_VERSION (CVE-2026-47729 Squidbleed unpatched) — refusing to build an unpatched proxy image"; \
         exit 1; \
       fi \
    && for pkg in apt libapt-pkg7.0; do \
         v="$(dpkg-query -W -f='${Version}' "$pkg")"; \
         echo "$pkg installed: $v (require >= $APT_MIN_VERSION)"; \
         if ! dpkg --compare-versions "$v" ge "$APT_MIN_VERSION"; then \
           echo "FATAL: $pkg $v is older than $APT_MIN_VERSION (CVE-2026-109518)"; \
           exit 1; \
         fi; \
       done \
    && for pkg in libc6 libc-bin libc-gconv-modules-extra; do \
         v="$(dpkg-query -W -f='${Version}' "$pkg")"; \
         echo "$pkg installed: $v (require >= $LIBC_MIN_VERSION)"; \
         if ! dpkg --compare-versions "$v" ge "$LIBC_MIN_VERSION"; then \
           echo "FATAL: $pkg $v is older than $LIBC_MIN_VERSION (CVE-2026-136270)"; \
           exit 1; \
         fi; \
       done \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /etc/squid/blacklists/ip /etc/squid/blacklists/domain /config /usr/share/squid/icons

COPY squid.conf /etc/squid/squid.conf
COPY startup.sh /startup.sh
COPY generate_squid_conf.sh /usr/local/bin/generate_squid_conf.sh
COPY blacklist_watchdog.py /usr/local/bin/blacklist_watchdog.py
# Staged outside /etc/squid because that path is a tmpfs at runtime (which would
# overmount and wipe a baked-in copy). generate_squid_conf.sh installs these
# into /etc/squid/error-pages on every run, boot and reload alike.
COPY error-pages/ /opt/squid-error-pages/
COPY squid-supervisor.conf /etc/supervisor/conf.d/

RUN chmod +x /startup.sh /usr/local/bin/blacklist_watchdog.py /usr/local/bin/generate_squid_conf.sh

RUN mkdir -p /run/squid /var/run/squid && chown -R proxy:proxy /run/squid /var/run/squid

EXPOSE 3128

# Stays root: startup.sh installs the transparent-proxy iptables rules (NET_ADMIN) and chowns the shared mounts; Squid itself drops to the "proxy" user.
ENTRYPOINT ["/startup.sh"]
