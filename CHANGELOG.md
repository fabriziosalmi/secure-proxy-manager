# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Reading this for API changes.** Anything that alters the HTTP surface (a
route removed, a response shape changed, a status code changed) appears under
a `### Removed` or `### Changed` heading with the phrase **BREAKING** and the
`X-API-Version` it corresponds to. Endpoint removals used to be recorded under
`### Fixed`, so a caller had to read every bullet of every release to find the
changes affecting it. Retired routes answer `410 Gone` naming their replacement
for at least one minor release before disappearing.

## [Unreleased]

### Added

- A settings save that carries a setting Squid applies only on a reload
  (`egress_default_deny`, `ssl_bump_enabled`, the cache, LDAP, upstream and
  proxy login settings, and the rest the Settings page reloads for) answers
  `data.reload_required: true` and names them in `data.reload_keys`, on
  `PUT /api/settings/{name}` and `POST /api/settings`. It answered
  `"status": "success"` with nothing else, and Squid kept the previous
  configuration until `POST /api/maintenance/reload-config`: measured on
  v3.45.4, egress default-deny saved as on still let a destination off the
  allowlist through 30 seconds later. The answer is otherwise unchanged, so
  no change is **BREAKING** and `X-API-Version` stays 1.

### Changed

- **BREAKING:** `POST /api/egress-allowlist` with an entry already on the
  list answers `200` with `data.already_listed: true` and the stored entry
  left as it was, instead of `400` `invalid_request` with
  `entry already in allowlist`. The `400` was the code a malformed entry
  gets, so a script re-applying its allowlist could tell "already there" from
  "refused" only by matching the text; the other four lists answer the same
  case with `200` and `already_listed` since 3.30.0. The page says the
  destination is already listed instead of marking the field invalid.
  `X-API-Version` stays 1: no route, field or other status code changes, and
  a caller that treated the `400` as "already there" reads the same fact from
  `already_listed`.
- **BREAKING:** `POST /api/blacklists/import` with a URL whose list is above
  the 32 MB cap answers `413` (`too_large`) instead of `400`, at the first
  attempt. The size refusal was retried like a network error, so the list
  was downloaded three times; measured on 3.45.4 with a 100,737,884-byte
  list over a 0.6 MiB/s link, the `400` came after 162 s, past the server's
  60 s `WriteTimeout`, and the client got no answer at all. A list whose
  server announces its size is now refused before its body is read. Other
  failed downloads are still tried three times. `X-API-Version` stays 1: no
  route or field changes, and the endpoint already answered `413` for an
  import that would pass the domain blacklist limit.

### Fixed

- The E2E jobs no longer fail before their first check when the hosted
  runner already has port 443 taken. `tests/ci-e2e.sh` publishes only the
  web's 8011 and 8443, the ports it talks to, through a compose override
  that changes nothing else, and prints who listens on 80 and 443 before
  `compose up`. It failed this way on two pull requests on 2026-12-28.

### Security

- The documentation toolchain pins vite 6.4.6, which fixes
  GHSA-p4f5-76q4-ffq7 (critical: a dev server exposed on the network
  permitted remote code execution, vite 4.0.0 to 6.4.5). The override in
  `docs/package.json` held vite at 6.4.5, so Dependabot could not propose
  the fix. Only the dev server (`npm run docs:dev`) is affected; the
  published site is static.
- The `wafeval` tool is built with golang.org/x/net 0.64.0, as the backend and
  the WAF already are, which fixes CVE-2026-97044. It was the one module left
  on 0.62.0, and the Trivy scan of the repository failed on it, on `main` every
  night since 2026-12-17 and on every pull request.
- The stacks pin grafana/grafana 13.4.1 and tailscale/tailscale v1.106.6, the
  newest tags on Docker Hub on 2026-12-28. The other third-party images
  (grafana/k6 2.4.0, nginx 1.31.11-alpine-slim, prom/prometheus v3.17.0)
  were already on theirs.
- The scan of the images the compose files pin passes again. With the
  repository scan green it ran for the first time since 2026-12-17 and found
  BusyBox CVE-2026-124747 and CVE-2026-38754, and Go CVE-2026-97044,
  CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 and CVE-2026-97053 in Go
  binaries built with Go 1.27.3 or 1.27.4, in all five images. No newer tag
  fixes them, so `.trivyignore.yaml` lists them scoped by purl to the exact
  builds, expiring 2027-01-31. The four entries due to expire on 2026-12-31
  still match in the newest tags and are extended to 2027-01-31.
- The image scan prints the findings `.trivyignore.yaml` suppresses
  (`--show-suppressed`), so the CI log shows whether an entry still matches
  anything when its expiry comes up.

## [3.45.4] - 2026-12-16

A request the WAF blocks gets its block page, where the client got a
403 with an empty body. Only the WAF changes behaviour; the other images
change only their version. No change is marked **BREAKING** and
`X-API-Version` stays 1.

### Fixed

- A request the WAF blocks gets the block page, and one it refuses while its
  inspection budget is spent gets the 503 page. The WAF sent only their
  header, so the client got a 403 or a 503 with an empty body. Both now carry
  the page with its `Content-Length`. The status line the WAF hands back no
  longer repeats its code (`HTTP/1.1 403 403 Forbidden`); clients saw Squid's
  own status line, so only the ICAP leg read it.

## [3.45.3] - 2026-12-16

A security fix release. A response the origin cuts short no longer reaches
the client as a whole one, and Squid no longer caches it for every later
client
([GHSA-473m-4954-2qpv](https://github.com/fabriziosalmi/secure-proxy-manager/security/advisories/GHSA-473m-4954-2qpv)).
Only the WAF changes behaviour; the other images change only their version.
Nothing is **BREAKING** and `X-API-Version` stays 1.

Until you can upgrade, `cache deny all` in `config/custom_squid_extra.conf`,
followed by a restart of the proxy container, stops Squid from serving a
truncated copy to other clients.

### Fixed

- A response or upload cut short on its way (the origin dropped the
  connection partway through) no longer reaches Squid as a whole one. The WAF
  ended its reply cleanly and without `Content-Length`, so Squid cached the
  part and served it to every later client as a complete file (an index cut
  at 272,000 of 363,112 bytes, served as `TCP_MEM_HIT`). The pass-through now
  keeps the message's `Content-Length` and ends its reply without the last
  chunk when the body stops short of it (Squid ends a body cut at the origin
  with an early last chunk) or the connection ends inside a chunk; the client
  gets an error and Squid keeps no copy. The WAF logs `body cut short, reply
  ended as broken`.

## [3.45.2] - 2026-12-15

Fixes responses and uploads of 64 KiB or more that the WAF passes through
without reading: they reached the client cut to the ICAP preview. No change is
marked **BREAKING** and `X-API-Version` stays 1.

### Fixed

- A response of 64 KiB or more that the WAF does not read (a binary, compressed
  text, a page from a LAN host) reaches the client whole. The WAF started its
  reply while Squid had sent only the ICAP preview, and asked for the rest of
  the body inside that reply; Squid dropped the ICAP connection and the client
  got the preview, logged as a 200 (1024 bytes of a 481,532-byte
  `Packages.gz`, measured). Package managers going through the proxy failed on
  any such file. Uploads of that size to a LAN host, and over-budget uploads
  passed with `WAF_FAIL_OPEN=1`, were cut the same way.

## [3.45.1] - 2026-12-12

Hardens the proxy container capabilities, reduces memory pressure during
blacklist feed imports, internalizes the unmaintained ICAP server library, and
separates transport handlers from background infrastructure. No change is
marked **BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.**
- No migration: `spm`, `spm-mcp`, and the web UI need no change.

### Security

- **Production proxy container drops all Linux capabilities.**
  `deploy/docker-compose.prod.yml` now matches `docker-compose.yml` (#757) by
  setting `cap_drop: [ALL]` on the `proxy` service and granting back only the
  eight capabilities its data plane uses (`NET_ADMIN`, `CHOWN`, `FOWNER`,
  `DAC_OVERRIDE`, `SETUID`, `SETGID`, `KILL`, `NET_BIND_SERVICE`).
- **Unmaintained `github.com/go-icap/icap` dependency removed from `waf-go`.**
  The ICAP server implementation is now maintained in `waf-go/internal/icap`
  (preserving its BSD-3-Clause license) without its deprecated `io/ioutil`
  calls. A temporary accept error, such as too many open files, is retried
  after a pause that grows to one second; the library retried it at once.
- The backend and the WAF are built with Go 1.27.5 and golang.org/x/net 0.64.0,
  which fix GO-2026-7037 to 7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052.
- Both compose files pin grafana 13.4.0, which no longer carries CVE-2026-116591
  and CVE-2026-137181, and prometheus 3.17.0, which fixes CVE-2026-78661.
- tailscale 1.106.5 fixes CVE-2026-107494, CVE-2026-124709 and CVE-2026-140044.
- The five images take the fixed distribution packages their base images do not
  carry yet, and the build fails below these versions: busybox 1.37.0-r32
  (CVE-2026-140044) in the backend, WAF, DNS and web images; OpenSSL 3.5.10-r0
  (CVE-2026-107494, CVE-2026-124709) in the backend, WAF and DNS images; libxml2
  2.13.9-r5 (CVE-2026-11979, CVE-2026-86138 to 86140, CVE-2026-86142,
  CVE-2026-86143) in the web image; glibc 2.43-2ubuntu2.8 (CVE-2026-136270) in
  the proxy image.

### Performance

- **Blacklist feed imports deduplicate via chunked indexed SQL lookups.**
  `backend-go/internal/handlers/blacklists.go` no longer loads the entire
  blacklist table into a Go map before inserting imported entries; it queries
  existing rows in 500-item `IN (...)` chunks against the SQLite `UNIQUE`
  index.

### Changed

- **Backend composition root decoupled from HTTP handlers.** Notification
  queueing, log-forward configuration loading, and proxy TCP probing moved out
  of `backend-go/internal/handlers` into `internal/notify`,
  `internal/logforward`, and `internal/proxycfg`.
- **WAF runtime state encapsulated in `waf-go/internal/runtime.Server`.**
  Package-level mutable globals (notification channel and counters, fail-open
  flag, IP block tracker, and ISTag epoch) are now owned by a struct rather
  than `package main` globals.

## [3.45.0] - 2026-11-26

The access log shows how long each request took. No change is marked
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.**
- No migration: the duration is read from a column the access log already
  stores. `spm`, `spm-mcp` and the web UI need no change.

### Added

- **The access log shows how long each request took** (#724, #738, by
  @susheelg1197). `GET /api/logs` returns `elapsed_ms` on every row: how long
  Squid took over the request, in milliseconds, or `null` for a DNS sinkhole
  row and for a row logged before the duration was recorded. The Logs page
  shows it in a Duration column, hidden on phones, and in the request detail,
  where a tunnel's duration reads "Tunnel open for". The CSV export is
  unchanged.

### Changed

- **CodeQL runs as a workflow in this repository instead of GitHub's default
  setup** (#739). Default setup does not analyse pull requests from forks,
  and main requires CodeQL results before a merge, so a contributor's pull
  request could not be merged. The workflow analyses the same languages with
  the same categories, on pull requests, on pushes to main and weekly.

### Security

- **The CI scan of third-party compose images ignores CVE-2026-124709 only
  in `tailscale/tailscale:v1.104.7`** (#737), in its `libcrypto3` and
  `libssl3` 3.5.9-r0, until 2026-12-26. The fix, 3.5.9-r2, waits for an
  upstream rebuild; v1.104.7 is still the newest stable tag. A newer image or
  another package version is scanned in full.

## [3.44.0] - 2026-11-25

The access log separates requests that failed beyond the proxy from the
ones that worked, and every page of the dashboard gets the same header
band. One change is marked **BREAKING** and `X-API-Version` stays 1:
`outcome=allowed` on the access log API no longer includes upstream errors.

**Upgrade notes.**
- A script that reads `GET /api/logs?outcome=allowed` or
  `GET /api/logs/export?outcome=allowed` as "every request no rule blocked"
  should ask for `outcome=allowed` and `outcome=upstream_error`, or for every
  row less `outcome=blocked`. `spm`, `spm-mcp` and the web UI need no change.
- The first start after the upgrade creates one index on the access log,
  `idx_proxy_logs_upstream_error`: 385 ms on 1,000,000 rows in our
  measurement, once.
- The production compose file pins grafana 13.3.2.

### Changed

- **BREAKING** (`X-API-Version: 1`): **`outcome=allowed` on `GET /api/logs`
  and `GET /api/logs/export` no longer lists the requests that failed beyond
  the proxy; `outcome=upstream_error` lists them.** A request no rule blocked
  whose status ends in `/502`, `/503` or `/504` (a name that does not
  resolve, a server that refuses, breaks off or does not answer in time, or
  sends that code itself) is an upstream error. `blocked`, `upstream_error`
  and `allowed` now split the log, each row in exactly one, and the count in
  `meta` follows. The response shape is unchanged, so `X-API-Version` stays
  1. A script that read `outcome=allowed` as "every request no rule blocked"
  should ask for `allowed` and `upstream_error`, or for every row less
  `outcome=blocked`. A partial index, `idx_proxy_logs_upstream_error`, keeps
  the new filter fast: on 1,000,000 rows with 3% upstream errors it answers
  in 2.1 ms, and `outcome=allowed` takes 76 ms against 59 ms for `blocked`
  (the same ratio as before). Start-up creates the index once after the
  upgrade: 385 ms on those rows.
- **Access logs: the outcome filter is one select with Any outcome, Allowed,
  Upstream error and Blocked**, the words of the Outcome badge, instead of
  the All, Allowed and Blocked buttons, and the live feed sorts its rows the
  same way.
- **Every page's title sits in a band across the top of the main column,
  on the line under the sidebar's brand.** The band is 64 px high on wide
  screens, as the sidebar header is, with the same border, so the two lines
  are one; it stays at the top while the page scrolls, and its title starts
  where the content starts. Over the title is the page's group in the
  sidebar (Insights, Traffic, Protection, System), read from the navigation
  for the route, so the Overview now shows "Insights" too and no page can
  name a group it is not in. The page's buttons are on the right of the
  band; on a phone they go under the title and wrap inside the band. A page description that says what the numbers count or over which
  time window (Overview, Analytics, Clients) is a line at the top of the
  content; the others (Access logs, Blacklists, Default-deny allowlist,
  Audit log) are the tooltip of an info button next to the title, shown on
  hover and on keyboard focus. An address no page answers shows "Page not
  found" in the band. The main column keeps its scrollbar gutter
  when a page does not scroll, so the content no longer moves sideways from
  one page to the next (Settings, Appearance was 4 px wider than every other
  page), and the Settings section list stays in view under the band.
- **Access logs: one time range select instead of From and Until, and the
  filters keep one row.** "Until" wrapped alone onto a second row with the
  internal-traffic switch, and the two empty date fields showed the
  browser's own date format (such as gg/mm/aaaa) in an English page. The
  select offers Any time, Last hour, Last 24 hours, Last 7 days and Custom
  range; only Custom range shows the two times, on a row of their own. A
  preset writes the same `since` that typing that time into From did, with
  `until` open, so the URL and the request to the API are as before, and a
  range from a link opens as Custom range with its times. The outcome,
  client and rule selects are named by their first option (Any outcome, All
  clients, Any rule) and are compact while nothing is chosen, so search,
  outcome, client, rule, time range and the internal-traffic switch sit on
  one row from a 1280 px window with the sidebar open; a chosen value
  widens its select so it reads whole, and the row may then wrap.
- **Overview: the four cards open the page that lists what they count, all
  in the same way.** Client requests opens the access log (it opened
  nothing), Blocked the blocked requests, Active clients the Clients page
  and Blacklist entries the blacklists. The whole card is the link, with the
  same hover (a stronger border, a tinted ground) and a focus ring around the
  card; no label is underlined any more, which made Blocked alone read as a
  text link under the pointer. When nothing was blocked in the last 24
  hours and there is no older block to list, Blocked by rule, Most blocked
  destinations and Latest blocks, three cards that each said so, are one
  line ("No client request was blocked in the last 24 hours."), and the
  requests chart takes the whole row.
- **Settings: each row keeps its control by its text, and every description
  is written the same way.** On a 1512 px screen the "Require proxy login"
  switch ended 886 px from the start of its label; each row (label,
  description and control) is now at most 768 px wide, in every section, so the switch or choice is
  next to what it sets. The help under a narrow field ("Refresh provider
  lists every (hours)", "Keep logs for (days)") was cut to the field's
  width in smaller type; field help, and the notes under a field, now have
  the size and the width of every other description. Two sections that
  looked selected at once were investigated: it happens only while the
  pointer is over the second one (its hover ground) or the keyboard focus
  is on it; once the pointer leaves, only the current section is
  highlighted, so nothing was changed there.

### Security

- **The backend takes gorilla/websocket at commit d67f418 (GO-2026-6278).**
  v1.5.3 draws the frame mask key from math/rand. The key is only generated
  on client connections and the backend only accepts WebSocket connections,
  so it was not reachable here; the upstream fix has no tagged release yet.
- **Base images and third-party images move:** grafana 13.3.2 in the
  compose files, and new digests for the golang, ubuntu, node and nginx
  base images. The Trivy exceptions for third-party images that expired on
  2026-11-30 are replaced by exceptions scoped to the exact binaries that
  still carry each CVE, expiring 2026-12-25.
- **The web image installs libxml2 2.13.9-r3 or later (CVE-2026-86144).**
  Its nginx base image still ships 2.13.9-r2; the release dry run found it
  before the tag.

### Fixed

- **The canary retries a failed `git fetch` before it gives up.** A resolver
  outage of about one second ("Could not resolve host: github.com") failed a
  release-track run before it aligned, and a nightly run would stay red until
  the next one. `scripts/canary.sh` now tries the fetch `FETCH_ATTEMPTS`
  times (3), `FETCH_RETRY_DELAY` seconds apart (10), on both tracks, and says
  so when it retries; after the last failure it is refused and nothing moves,
  as before. Only the fetch is retried: every check of the run still runs
  once.
- **Access logs: a request that failed beyond the proxy reads "Upstream
  error", not "Allowed".** A request no rule blocked that ended in 502, 503
  or 504 (`TCP_TUNNEL/503` for a name that does not resolve or a server that
  refuses, `TCP_MISS/502` or `/504` for a broken or late answer) had a green
  "Allowed" badge, as if it had worked. It now has an amber "Upstream error"
  badge in the table and in the request details, whose "Why" says no rule
  blocked it and gives the code, and in a client's recent requests on
  Clients. Blocked requests are unchanged; the outcome filter lists these
  requests under Upstream error (see Changed).
- **A host name no longer breaks in the middle of a label.** The top
  destinations of a client split "gsp57-ssl-background.ls.apple.c" from "om",
  and a source URL on Blacklists split "maste" from "r/hosts": both used
  `break-all`, as did a client's recent requests. They now wrap only after a dot or a slash, each label with its
  hyphens on one line (a label longer than 24 characters may still break, so
  it cannot run out of its column). The access log's Request column keeps
  each destination on one line, cut with an ellipsis, whole in its tooltip.

## [3.43.2] - 2026-11-20

Maintenance: newer bases and dependencies, and a release dry run and CI that
exercise what they did not. Nothing is **BREAKING** and `X-API-Version`
stays 1.

**Upgrade notes.** Nothing to do. The backend's SQLite driver moves to
modernc.org/sqlite 1.62.0; one database was opened by 3.43.1, then by this
driver, then by 3.43.1 again, with the data intact and `PRAGMA
integrity_check` clean at each step, so a rollback to 3.43.1 reads what 3.43.2
wrote.

### Changed

- **Dependency updates.** modernc.org/sqlite 1.62.0 (modernc.org/libc 1.80.1)
  and golang.org/x/oauth2 0.38.0 in the backend; jsdom 31 for the UI tests,
  whose style checks now compare a `max(px, %)` length as numbers because
  jsdom 31 writes the percentage to six significant digits; and the release
  workflow's sigstore/cosign-installer 4.1.3, docker/login-action 4.8.0 and
  github/codeql-action 4.39.3.
- **The `spm-mcp` image runs on Python 3.15** (`python:3.15-slim`, 3.15.2,
  pinned by digest). Its two locks are regenerated for 3.15 with the same
  versions; every compiled dependency (cffi, pydantic-core, rpds-py,
  cryptography) has a 3.15 wheel for x86_64 and aarch64. The backend, WAF
  and DNS images move to Alpine 3.24.4.
- CI: the "Docker build" job now builds the `spm-mcp` image and starts the
  server from it (`tests/shell/mcp_image_test.sh`): Python version, `pip
  check`, imports, non-root user, an MCP initialize over stdio, and the
  startup error behind a redirect. No workflow built that image before, so a
  change of its base passed CI unbuilt.
- **A release dry run installs cosign, logs in to Docker Hub and verifies the
  current release.** It skipped all three, so the release-only steps that a
  dependency update touches (cosign-installer, docker/login-action for Docker
  Hub) would first run on a tag, where a fix needs another release. Now it
  installs cosign, logs in to Docker Hub when the credentials exist, and runs
  `scripts/cosign-verify.sh` on the current release's `:latest` on GHCR and
  on the Docker Hub mirror. It still signs, tags and mirrors nothing:
  `tests/shell/release_dry_run_test.sh` holds every such step to a release
  tag.

## [3.43.1] - 2026-11-20

Two fixes for what 3.43.0 left behind. Nothing is **BREAKING** and
`X-API-Version` stays 1.

**Upgrade notes.**
- A deployment that follows releases with `scripts/canary.sh`
  (`CANARY_TRACK=release`) from a copy of the script outside its checkout
  could not move past 3.43.0: the 3.43.0 canary stops before aligning. Align
  it to 3.43.1 once by hand, or run the 3.43.0 script once from a copy kept
  inside the checkout (for example `.canary-once/canary.sh`); from 3.43.1 on
  it moves by itself.
- The optional observability and Tailscale profiles pull newer images
  (grafana 13.3.1, prometheus v3.16.0, tailscale v1.104.7).

### Changed

- **The optional observability and Tailscale services move to newer
  upstream images.** grafana 13.3.1, prometheus v3.16.0 and tailscale
  v1.104.7 in both compose files, and k6 2.4.0 for the adversarial tests,
  each pinned by digest. The tags they replace ship Go binaries with
  CVE-2026-97054 (GO-2026-6859, a crash of an HTTP/1 server through a race in
  `MaxBytesReader`, fixed in Go 1.26.11 / 1.27.4). tailscale v1.104.7 is
  built with a fixed Go. grafana 13.3.1, prometheus v3.16.0 and k6 2.4.0, the
  newest tags, are not yet: the image scan carries an exception for exactly
  those 18 binaries, by path, until 2026-12-04. The images this project
  builds use Go 1.27.4 and are scanned at release with no exception.

### Fixed

- **The release-track canary reads the installer of the checkout it runs
  in.** Since 3.43.0, `scripts/canary.sh` with `CANARY_TRACK=release` checks
  that a release's images are published with `deploy/install.sh`, which it
  looked for next to the script. Run from a copy outside the checkout, as a
  systemd unit does so that a reset cannot rewrite the running script, it
  stopped with "deploy/install.sh not found" before aligning, so a deployment
  on the release track could not move to a newer release. It now takes the
  installer from the checkout of its working directory. The test runs the
  canary from such a copy, against a deployment that carries its own
  installer.

## [3.43.0] - 2026-11-17

Hardening: what the proxy, the CLI, the MCP server, the installer and the
release say they did is now what they did. One change is marked
**BREAKING** and `X-API-Version` stays 1: nine configuration operations that
never declared `dry_run` now refuse it instead of applying the change.

**Upgrade notes.**
- A raw API call that sent `dry_run` to one of the nine operations listed
  below gets `400 invalid_request` and nothing changes. `spm`, `spm-mcp` and
  the web UI never send it there.
- The release workflow now publishes all five images or none: no version tag
  or `:latest` moves until every image has passed its scan, and on GHCR each
  image is signed before it is tagged.
- `spm-mcp` 0.5.1 carries the redirect and startup-hint fixes below and is
  published to PyPI separately; it works with 3.41.0 or later.

### Changed

- **No image of a release is tagged until all five have passed their scan.**
  The release workflow builds, pushes by digest and scans every image first,
  and moves no `vX.Y.Z` or `latest` tag until all five have passed the scan
  and the `spm` binaries are signed. Then, for each image, it checks that the
  scanned digest resolves, signs it on GHCR, and only after that gives it its
  GHCR tags, so on GHCR a signing failure leaves the image untagged instead of
  tagged and unsigned. The Docker Hub mirror follows: copying the digest to
  Docker Hub creates its Hub tags, and the Hub copy is signed after that. A
  red scan on one image no longer leaves an image that finished first
  published on its own, as dns was in 3.26.0 while web failed its scan and the
  other three stopped. A failure while publishing is finished by re-running
  the failed jobs of the same run, with the digests that were scanned, without
  cutting a new release. Each scanned digest is handed to publishing under a
  name that carries the run attempt, and publishing reads, for each image, the
  digest of the newest attempt: a full rerun publishes the digests it rebuilt
  and scanned, and a rerun of the failed jobs only still finds the earlier
  attempt's.
- CI: a newer push to a pull request cancels the CI run of the commit it
  replaces, so a superseded run no longer holds runners the new head waits
  for. Runs on main, in the merge queue, the nightly run and manual runs each
  get a group of their own and are never cancelled or queued behind another
  run.
- **BREAKING** (`X-API-Version: 1`): **a request that carries `dry_run` to a
  configuration change that has no preview is refused and changes nothing.**
  The nine operations that take a configuration snapshot first but do not
  declare `dry_run` (`PUT /api/settings/{name}`, `POST /api/settings`,
  `PUT /api/waf/policy`, `POST /api/waf/policy/exceptions`,
  `POST /api/waf/policy/observe-rules`, `POST /api/egress-allowlist`,
  `DELETE /api/egress-allowlist/{id}`, `POST /api/client-groups`,
  `PUT /api/client-groups/{id}`) answer `400 invalid_request` to a
  `dry_run` other than `false` or empty, before their handler runs. They ignored the
  parameter and applied the change, while the snapshot taken before every
  change was skipped for a request carrying `dry_run`, so a caller that asked
  for a preview got the change with no snapshot to restore. `dry_run=false`,
  an empty `dry_run` or none runs them as before. A test lists every route behind the
  snapshot and holds each to this or to a real preview.

### Fixed

- **The installer installs the newest release whose images are published.**
  It took the newest `vX.Y.Z` git tag, which exists from the moment it is
  pushed, while the images are published only at the end of the release run
  and never when a gate fails: an install or update in that window, or on a
  release whose images were never published, stopped at the image pull with
  `manifest unknown`. `deploy/install.sh` now asks `ghcr.io` anonymously
  whether the five images (web, backend, waf, proxy, dns) of the tag exist
  before it clones or moves the installation. A tag without them is skipped,
  with a `[WARN]` naming it and the missing images, at most twice; then it
  stops. When the registry cannot be asked it stops with an error and changes
  nothing, rather than install an older release. An explicit `SPM_VERSION`
  is checked the same way and never falls back. `scripts/canary.sh` follows
  the same rule on its `release` track, using the installer's own check.

- **The blacklist auto-refresh refuses a feed above 32 MB, the cap the import
  already used.** It read up to 200 MiB of a feed into memory, in a backend
  limited to 128M, and cut a larger feed short with no error, so the entries
  past the cut were handled as dropped. A feed above the cap now counts as
  failed: its entries stay, nothing of that list is removed in that run, and
  its source reads "not downloaded: larger than the 32 MB cap". A custom feed
  between 32 MB and 200 MiB that refreshed before now fails the same way; the
  import and the refresh share one constant, so the two caps cannot drift.
- **A tar-pitted block no longer holds the shared inspection budget.** A
  client blocked more than three times in a minute still waits 10 seconds for
  each further block page, but its request now gives back the inspection
  budget and lets go of its body before that wait, not after. One client's
  repeated blocked uploads can no longer make other clients' requests wait for
  the budget and fail with a 503.
- **A page that fails to load after an upgrade offers a reload that works.**
  A tab left open across an upgrade asks for page files the new build no
  longer serves. The error screen now says a new version was installed and
  its button reloads the page. Before, its Try again button brought back the
  same error every time, because the failed load is kept until the page is
  reloaded. Other errors keep Try again.
- **Change password accepts every password the backend accepts.** The form
  counted only 20 symbols as a special character, so a passphrase such as
  `correct-horse-9`, whose only symbols are hyphens, kept the button disabled
  although the API takes it. It now counts any character that is not an
  ASCII letter or digit, as the backend does, and counts the length in
  characters, so a 7-character password with an emoji is no longer shown as
  long enough.
- **Removing the last rows of a later page moves the table back a page.** On
  Blacklists and the Egress allowlist, removing every row of page 2 or later
  left the table on a page past the end. It showed the
  empty state, as if the list were empty, with no Previous button to go
  back. The table now moves to the last page that has rows.
- **A refused access-log search says why.** The Logs search box stops at the
  256 characters the backend takes. When the backend refuses the filters,
  for example a longer search that arrives through the global search, the
  table shows the backend's reason ("q is too long") instead of "logs did
  not answer", and offers no Retry, which would be refused the same way.
- **Blocked IPs and IP exceptions accept a single IPv6 address or network.**
  Add entries, Single entry, refused `2001:db8::1` and `2001:db8::/32` as
  "not an IPv4 address or network", although the backend and the proxy take
  IPv6 and a pasted list already added it. The form now checks IPv6 the way
  the backend does and refuses only what the backend refuses, saying "not
  an IP address or network".
- **After Reset statistics, Clear the log or Delete older logs, the pages
  show the emptied figures.** Reset statistics marked no cached figure out
  of date, and the other two only the Logs page, so for up to a minute
  Logs, Clients, Overview and Analytics could show the numbers from before
  the deletion. Every figure counted from the request log or the WAF is now
  fetched again.
- **`spm` stops at a redirect and names where it points.** The `web`
  service's plain HTTP ports answer every `/api/` path with a 301 to its
  https address. `spm` followed it, so a `POST` or `DELETE` arrived there as a
  `GET` with the token. When the https certificate passed (`--insecure`, or a
  certificate an authority signed), its 200 read as done, and
  `spm blocked-ips add` printed "Added" and exited 0 with nothing added. A redirect is now an error that
  names its target, nothing is sent there, and the exit status is 3.
- **`spm-mcp` 0.5.1 reports a redirect as an error that names where it
  points.** A 3xx answer, such as the one the plain HTTP port gives, came back
  as a successful empty result, and at startup as "not an OpenAPI document".
  It is now an error naming the `Location`, with the hint to set `SPM_URL` to
  that server's address. The startup error now carries that hint, and the
  one for a refused token, which it used to drop: with `SPM_URL` on the plain
  HTTP port it is the only error shown. The fix ships in `spm-mcp` 0.5.1, which works with the same
  servers as 0.5.0 (3.41.0 or later).
- **`spm <list> remove VALUE` removes the entry written as `VALUE`.** With
  both `example.com` and `.example.com` on the default-deny allowlist and the
  wider one newer, `spm allowlist remove example.com` removed `.example.com`,
  printed "Removed example.com" and exited 0, so default-deny then blocked the
  subdomains. The exact entry now wins. A loose match (`.example.com` or
  `*.example.com` for `example.com`) still counts when it is the only one, and
  one that fits several entries is refused with exit status 1 and nothing
  removed. The search reads every page, so an entry beyond the first 1000
  matches is found instead of reported as not on the list. The search sent to
  the server is the bare name: the server reads `*` in a search as a literal
  character, so `spm allowlist remove '*.example.com'` said it was not on the
  list while `.example.com` was, and a blocked domain kept as
  `*.ads.example.org` could be removed only as written. "Removed" names the
  entry as the list writes it, which a loose match may write differently
  from `VALUE`.
- **`spm login` sends a saved token only to the server it was saved for.**
  `spm login --url https://OTHER:8443` without `--token` pinned the other
  server's certificate and then sent it the token saved for the first server,
  without asking. It now asks for a token for any address other than the
  saved one, and reuses the saved token for the same address. When the server
  refuses a reused token, the message says to give a new one with `--token`.
- **`spm login --insecure` to an https address is refused.** It pinned
  nothing, printed "Signed in" and exited 0, and every later command, which
  checks the certificate, then failed with exit status 3 against the default
  self-signed one. It now exits 2 with nothing sent, and the message names
  `--fingerprint` as the way to pin without the question.
- An extra HTTPS port set in Settings carries HTTPS even below 1025 (993,
  465, 636, 853), with SSL bump on or off. The proxy used to refuse it as
  `port_policy`, because the `Safe_ports` rule ran first: the tunnel
  (`CONNECT`), each request inside a bumped tunnel (an `https://` request
  that Squid checks again) and an `https://` URL a client asks the proxy to
  fetch without a tunnel. Plain HTTP to such a port, and HTTPS to a port
  that is not listed, are still refused. Ports such as 44, 8 and 844 are
  now added too: they were taken as already present because 443 and 8443
  contain them.
- **The WAF reconciler notices a WAF restart it did not see.** Every 30
  seconds it reads the heuristics the WAF runs and pushes the stored value of
  each one that differs, so a WAF that restarted between two passes, or a
  restore that changed a `waf_h_*` setting, no longer leaves the WAF on its
  `WAF_H_*` compose defaults. A WAF that matches gets no writes; a WAF whose
  running heuristics cannot be read gets every stored value.
- **Saving or restoring only the time window or the bandwidth limits reaches
  the proxy.** `time_restrictions.conf` and `bandwidth_limits.conf` are
  rewritten when a request carries any of their settings, not only the
  toggle, so `PUT /api/settings/{name}` (`spm settings set
  time_restriction_start 09:00`) and a snapshot restore that changes only a
  time or a limit no longer leave the proxy on the old values.
- **Changing one setting takes a configuration snapshot first.**
  `PUT /api/settings/{name}` (`spm settings set`) is preceded by a snapshot,
  as `POST /api/settings` is, with the reason "before a change to setting
  {name}", so the configuration history can undo it and tells it apart from a
  settings save.
- **`POST /api/maintenance/reload-config` no longer answers "Proxy reloaded"
  when exporting the lists failed.** The proxy still reloads, and the answer
  is `200` with `status: "partial"` and `code: "export_failed"`, saying the
  proxy enforces the list files already on disk. The dashboard shows it as a
  warning, not as applied and not as a reload that could not be requested. A
  `trigger_write_failed` answer no longer claims the lists were exported when
  they were not.

## [3.42.0] - 2026-11-16

The MCP server offers 102 tools instead of 13. Nothing in the API is
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** `spm-mcp` 0.5.0 picks up the new tools from this release
with no update. The read-only server (the default) offers 51 reading tools;
the 51 that change the proxy need `SPM_MCP_READONLY=false` and a write token,
and the 19 that remove something answer what they would remove unless the
call says `confirm: true`. An MCP client that auto-approves tools sees the
new reading tools at once.

### Added

- **The MCP server offers 102 tools instead of 13.** The registry names 89
  more operations for MCP: 43 reads (status, WAF, settings, client groups,
  snapshots, traffic analytics, the lists and their sources), offered by the
  read-only server, and 46 changes, offered only with
  `SPM_MCP_READONLY=false` and a write token. The 19 that remove something
  answer what they would remove unless the call says `confirm: true`.
  `spm-mcp` 0.5.0 picks them up from the server with no update. Kept from MCP
  on purpose, and held there by a test: one setting or every setting, the
  WAF policy and its exceptions, a configuration restore, the sign-in rate
  limit, the DNS server scan and the database optimize. A test also checks
  that a token can call every MCP tool, and writes the tool table in
  `mcp/README.md` from the registry.

## [3.41.0] - 2026-11-16

Every operation offered to MCP is now named in the API's registry, and
`spm-mcp` 0.5.0 builds its tools from it. Nothing in the API is
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** `spm-mcp` 0.4.0 keeps working against this release: no
route it calls changed. `spm-mcp` 0.5.0 needs this release: against an
older server it answers an error naming 3.41.0 instead of a list of tools.
Its tool arguments follow the API (see Changed).

### Added

- **The operations offered to MCP are named in the registry.** An operation
  marked for MCP publishes `x-spm-mcp-name`, and one whose answer carries text
  others can shape (traffic, third-party feeds) `x-spm-untrusted`. A test
  holds every MCP operation to one unique name and keeps the 13 existing
  names.
- **`GET /api/logs` and `GET` on every list declare their query parameters**
  in the OpenAPI document (`limit`, `offset`, `search` on the lists; `limit`,
  `offset`, `sort`, `order`, `outcome`, `q`, `since`, `until` and the rest on
  the logs). A test checks that each list honours `limit`, `offset` and
  `search`.

### Changed

- **`spm-mcp` 0.5.0 builds its tools from the server's OpenAPI document**
  instead of a list in its source: one tool per operation the server names
  for MCP, with the API's own argument schemas. It needs this release of the
  server and says so against an older one. The arguments are the API's:
  `spm_unblock_domain` takes `id` (was `entry_id`), `spm_recent_logs` takes
  every filter of `GET /api/logs` with its default `limit` of 25 (was 50),
  `spm_list_domain_blocklist` takes `limit`, `offset` and `search`, and
  `spm_top_domains` answers the 20 hosts the API answers (its `limit` is
  gone). The domain blocklist's answer is now marked untrusted, since its
  entries can come from third-party feeds.

### Fixed

- The summaries of `GET` on the IP and domain lists named `page` and
  `page_size`, which the handler never read; they now say `limit`, `offset`
  and `search`.

## [3.40.1] - 2026-11-16

`spm` no longer sends a `dry_run` request to a server that would run it.
Nothing is **BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** Replace `spm` 3.40.0 with this release if it talks to a
server before 3.40.0: that server ignores `?dry_run=true` and runs the call.

### Added

- **`spm <list> clear` without `--yes` says how many entries would go**,
  asking the server for a `dry_run` preview, and still removes nothing.

### Fixed

- **`spm api` no longer sends a `dry_run` request to a server that would run
  it.** A server before 3.40.0 ignores `?dry_run=true` and runs the call, so
  `spm api` reads the server's OpenAPI document first and, when the operation
  does not declare `dry_run`, sends nothing and exits 1. The clear preview
  checks the same way and, against such a server, says what it would do
  without asking.

## [3.40.0] - 2026-11-16

One error shape and previews before destructive calls. Every error answer
carries a `code` from a fixed list, and the 21 operations that remove or reset
something answer what they would do on `?dry_run=true`, changing nothing.
Nothing is **BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** Nothing to do. A client that read `detail` keeps working;
`code` is new beside it.

### Added

- **Every error answer carries a `code`** from a fixed list (`invalid_request`,
  `unauthorized`, `forbidden`, `token_scope`, `not_found`, `conflict`, `gone`,
  `too_large`, `unprocessable`, `rate_limited`, `internal_error`,
  `upstream_unreachable`, `unavailable`, and the three reload and cache ones),
  so a client branches on it instead of reading `detail`. The refusals the
  middleware answers carry it too, and a read token refused a write says
  `token_scope`. The OpenAPI `Error` schema requires it and enumerates the
  list.
- **`?dry_run=true` on the 21 operations that remove or reset something**
  (clear-all and bulk-delete on every list, source removal, log clearing,
  counter reset, restore-config, clear-cache, client group delete, token
  revoke): the answer is `200` with `data.dry_run: true` and what the call
  would do (`removed`, `kept`, `revoked`, the restore's counts), and nothing
  changes. A test runs each one on a seeded database and compares every row
  of every table and every file under the configuration directory before and
  after, then makes the real call, which must change them and answer the same
  counts. Any other `dry_run` value answers `400`, and neither it nor a
  preview takes a configuration snapshot.

### Changed

- The `Error` schema of `GET /api/openapi.json` lists every field an error
  answer carries (`code`, `errors`, `data`, `waf_status`, and `message`,
  deprecated, which repeats `detail` on a reload trigger failure) and is
  closed. The request agreement test checks every error answer its cases
  provoke against it (51 today).
- The rate limit answers its JSON with `Content-Type: application/json`; it
  was `text/plain`.

## [3.39.0] - 2026-11-15

`spm`, the API from a terminal: in the backend image and as signed release
binaries, with commands under the dashboard's names. Nothing is
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** Nothing to do. `spm` is in the backend image
(`docker compose exec backend spm`), and this release attaches the binaries
with `SHA256SUMS` and its signature; verify them as SECURITY.md shows.

### Added

- **`spm`, the API from a terminal** (`backend-go/cmd/spm`; see the Command
  line guide). `spm login` checks the server's certificate and pins it only
  after you confirm its fingerprint, checks the API token, and saves both to a
  config file of mode 0600. `spm status` and `spm api METHOD PATH` call the
  API; `spm api` refuses before sending a method and path that are no
  operation of its release, a body that is not JSON, or a body sent to an
  operation that reads none, and `--dry-run` prints the request. The exit
  status says what happened (0 done, 1 refused, 2 usage, 3 unreachable,
  certificate mismatch or server error). A test runs it against the backend
  binary the release ships, behind a TLS server whose certificate no
  authority signed.
- **`spm` ships**: in the backend image (`docker compose exec backend spm`),
  and as release binaries for Linux, macOS and Windows built in the pinned
  golang image, with `SHA256SUMS` signed keyless by the release workflow (see
  SECURITY.md for `cosign verify-blob`). `spm version` names its commit.
- **`spm` commands under the dashboard's names**: `blocked-ips`,
  `blocked-domains`, `ip-exceptions`, `domain-exceptions` (list, add,
  remove by value, clear with `--yes`, import, export, sources), `allowlist`,
  `history` (list, take, diff, restore with `--yes`), `sign-in-limits`,
  `settings` and `logs`. The 41 operations they call are marked `cli` in
  `x-spm-surfaces`, and a test holds the registry to the commands both ways.

## [3.38.0] - 2026-11-15

The database reset asks for a confirmation, and the egress provider routes
answer each failure with its own status. Both are **BREAKING** for a caller
that relied on the old answers; `X-API-Version` stays 1.

**Upgrade notes.** A script that calls `POST /api/database/reset` must send
`{"confirm": "RESET"}`. A client that reads the status of the egress provider
routes sees `404` for an unknown provider and `409` for an apply-held with
nothing held, where it saw `400`.

### Changed

- **BREAKING** (`X-API-Version: 1`): `POST /api/database/reset` takes
  `{"confirm": "RESET"}` and answers `400` without it. It emptied every table
  but `users` on a bare POST. API tokens could already not call it.
- **BREAKING** (`X-API-Version: 1`): the egress provider routes answer `404`
  for a name that is no provider (`PUT /api/egress-providers/{name}`,
  `.../refresh`, `.../apply-held`), and apply-held answers `409` when nothing
  is held or the held update cannot be applied, and `500` on a database
  failure. Each was `400`. The dashboard reads these as messages and is not
  affected.

## [3.37.0] - 2026-11-15

Every write operation in `GET /api/openapi.json` says what it reads, a body
schema or `x-spm-body: none`, and a test holds each schema to its handler
both ways, so a client can build its requests from the document. Nothing
is **BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** Nothing to do: no schema or configuration change.

### Added

- **The lists' write operations describe their requests** in
  `GET /api/openapi.json`: a body schema (bulk delete with 1 to 1000 ids, the
  source scope, the imports) or `x-spm-body: none` (removals, clear-all,
  presets). A test holds each schema to its handler both ways. The add of
  the default-deny allowlist now lists `include_subdomains`.
- **The egress provider writes describe their requests**: a custom list
  (`url`, `label`), enabling a provider (`enabled`, and `confirm_shared` for a
  shared network), and the removal, refresh and apply-held, which read no
  body.
- **The WAF policy, configuration history and client group writes describe
  their requests.** The WAF policy and client group schemas are closed, as
  their handlers refuse a field they do not know; the categories toggle,
  which the WAF validates, is held to its schema by a test in the WAF.
- **Every write operation describes what it reads.** The last ones: sign-in,
  the password change, API tokens, the DNS scan, the restore from a backup
  file, the maintenance actions, the logs, the database, and the log forward
  and alert tests. `POST /api/logs/clear-old` publishes its `days` query
  parameter. A new write operation that does not say what it reads fails the
  build.

### Changed

- Request schemas no longer say `additionalProperties: false` where the
  handler ignores a field it does not know (the lists, and
  `PUT /api/settings/{name}`): the schema said such a request was refused.
- `POST /api/waf/policy/exceptions` refuses an exception without a rule, or
  without a host, a path or a target, itself, with the `422` the WAF answers
  for it. It sent one on to the WAF, and answered `503` while the WAF was
  down.
- `POST /api/ip-blacklist/import` and `POST /api/domain-blacklist/import`,
  retired with `410`, are marked api-only; the dashboard never called them.

## [3.36.0] - 2026-11-15

Every API operation says whether the dashboard and the MCP server reach it,
and the dashboard now reaches every one it is meant to. Three
duplicate statistics routes answer `410 Gone`: that is **BREAKING** for a
caller that used them, and `X-API-Version` stays 1.

**Upgrade notes.** No schema change. Callers of `GET /api/traffic/statistics`,
`GET /api/domains/statistics` or `GET /api/analytics/top-domains` move to the
route the `410` names. `/etc/nginx/ssl` in the `web` service is now the
`web-tls` volume instead of a tmpfs, in both compose files: the change takes
effect with the compose file of this release. Without a mounted
certificate, the first start after the upgrade makes one more self-signed
certificate; from then on it stays the same across restarts and upgrades, so
browsers warn once more and then no longer. A certificate mounted at
`/etc/nginx/ssl/server.crt` and `server.key` is used as before. An override
that mounts its own directory at `/etc/nginx/ssl` replaces the volume. An
override that lists `/etc/nginx/ssl` under the `web` service's `tmpfs` must
drop that line: compose refuses to start with `target /etc/nginx/ssl already
mounted` (measured with a copy of the old tmpfs list).

### Added

- **Delete older logs** (Settings > Admin and backup > Maintenance): delete
  the logged requests and WAF records older than a number of days now, after
  a confirmation naming the days; the result says how many went.
- **Check the CA setup** (Settings > HTTPS inspection): lists what is wrong
  with the inspection CA (no certificate, no certificate database, the private
  key where other services can read it), or says it is in place.

- **Remove several entries at once** on the Blacklists page (every list) and
  on the Default-deny allowlist: check rows, or every row of the page from
  the header, and remove them in one request after a confirmation naming the
  count. A search or another page starts with none checked, so the action
  never covers a row that is not on screen.
- **Empty an exception list or the default-deny allowlist** like a blocked
  list, from a danger zone that names the count. The two exception lists gain
  `POST /api/{list}/bulk-delete` and `DELETE /api/{list}/clear-all`, which
  until now only the blocked lists and the default-deny allowlist had.

- **Sign-in limits** (Settings > Admin and backup): the addresses that failed
  to sign in within the window, refused ones first with the time they may
  sign in again, and a button that lets one sign in again at once. The rule
  is stated with the configured limit and window. Letting an address sign in
  again is in the audit log ("Let 192.0.2.7 sign in again").
  `GET /api/security/rate-limits` lists the addresses in that order and adds
  `last_attempt` and, for a refused one, `until`; it used to answer in no
  fixed order.

- **Where each operation is reached** (`GET /api/openapi.json`): every
  operation carries `x-spm-surfaces` (`api`, and `ui`, `cli`, `mcp` when the
  dashboard, the `spm` command or the MCP server offer it) and, when only the
  API is meant to offer it, `x-spm-api-only` with the reason;
  `x-spm-not-in-ui` says why the dashboard leaves an operation to the command
  and the MCP server. Tests keep the list true for the dashboard and the MCP
  server, and fail on an operation that carries no decision.

### Changed

- The web UI's self-signed certificate is kept across restarts and upgrades
  (the `web-tls` volume) and made again only within 30 days of its end. It
  was made anew at every start, so every browser warned again and a device
  that had trusted it stopped. A certificate an operator put there is never
  replaced.
- The selection bar of a list sits between its search and the table, in view
  while the top rows are checked; it was under the pagination. It keeps its
  height before a row is checked, with a hint, so the table does not move
  under the pointer.
- The Default-deny allowlist page shows its destinations before the provider
  lists, which took twenty rows to scroll past.
- The audit log says why a sign-in failed in words ("Wrong username or
  password", not `bad_credentials`), names a default-deny domain as the page
  does ("debian.org and its subdomains", not ".debian.org"), says how many
  requests clearing the access log deleted, and shows closing the setup
  wizard as that, not as a changed setting.
- Configuration snapshots no longer hold `wizard_completed`, so closing the
  setup wizard is not a configuration change, and their reasons use the
  Default-deny allowlist's name.
- `POST /api/logs/clear` answers `500` on a database failure instead of "All
  logs cleared", and answers `data.removed`.
- Every operation in `GET /api/openapi.json` has a summary; 17 had none, and a
  test now fails on one that does not.
- On a phone, the Kind column of a list is left out, so a row's remove button
  is in view without scrolling the table sideways.
- `POST /api/logs/clear-old` answers `400` for a `days` that is not a whole
  number from 1 to 3650; it fell back to 30 in silence, so `?days=0` or
  `?days=abc` deleted a month of history. A database failure answers `500`
  instead of "Cleared old logs" with nothing deleted, the deletion is an audit
  event, and the answer adds `data.removed` and `data.days`.
- `POST /api/{list}/bulk-delete` accepts 1 to 1000 IDs and answers `400`
  beyond; 32,767 IDs or more reached SQLite's limit on bound parameters and
  answered `500`. It answers `data.removed` as the other removals do (`deleted`
  stays), and `DELETE /api/{list}/clear-all` answers `data.removed` too.
- `GET /api/analytics/top-destinations` says for each host whether the proxy
  enforces its name from the domain blacklist now (`on_blocklist`), the one
  thing `GET /api/domains/statistics` had that it did not.
- The MCP tool `spm_top_domains` reads `GET /api/analytics/top-destinations`
  and keeps the first `limit` hosts (at most 20). The route it called ignored
  `limit`.

### Removed

- **BREAKING** (`X-API-Version: 1`): three statistics routes answer
  `410 Gone` naming their replacement. Nothing in the dashboard called them.
  - `GET /api/traffic/statistics`: use `GET /api/logs/timeline` (`?hours=` up
    to 720) for requests and blocks per hour, or
    `GET /api/analytics/blocked-by-day` for blocks per day and rule.
  - `GET /api/domains/statistics`: use `GET /api/analytics/top-destinations`.
  - `GET /api/analytics/top-domains`: use `GET /api/analytics/top-destinations`.
    It folded every name into its last two labels (`a.co.uk` and `b.co.uk`
    were one `co.uk`), ignored `limit`, and, like `domains/statistics`,
    answered an empty list when its query failed.

## [3.35.0] - 2026-11-14

Every change to the configuration can be compared and undone. Nothing is
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** Nothing to do: the new `config_snapshots` table is created
at start, and the first snapshot is taken before the next change.

### Added

- **Configuration history** (Settings > Admin and backup): a snapshot of
  the settings, client groups, WAF policy and Default-deny allowlist is taken
  before every change to them, and on demand. Any snapshot can be compared
  with the configuration in force (a secret is named, never shown) and
  restored exactly; a restore takes a snapshot first, so it can be undone.
  The newest 200 are kept. The blacklists and the IP and domain exceptions
  are not in a snapshot: the full backup has them.

## [3.34.0] - 2026-11-14

Proxy login can check each user against an LDAP directory. Nothing is
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** No schema or configuration change is needed: proxy login
keeps its local proxy account until *Who signs in* is set to *LDAP
directory*. The search account's password is written to the `proxy-secrets`
volume added in 3.33.0.

### Added

- **Proxy login from an LDAP directory** (Settings > Clients and access >
  Login): each user signs in to the proxy with their own account in
  OpenLDAP or Active Directory, optionally only the members of one group
  (others get `403`). The search account's password is stored encrypted and
  written only to the `proxy-secrets` volume, where Squid's helper reads it
  from a file; it is not on a command line or in `squid.conf`. With LDAP
  chosen and its settings incomplete, every client is refused: the proxy
  never falls back to the local proxy account.

## [3.33.0] - 2026-11-14

The backend can forward the access log and the audit log to a syslog
server or SIEM, and the proxy can send every request through an upstream
proxy. Nothing is **BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** No schema change is needed; both features are off until
switched on. The compose files add a named volume, `proxy-secrets`, mounted
by the backend and the proxy: `docker compose up -d` (or the installer)
creates it. An install that runs its own compose file must add it to both
services, or the upstream proxy's login is not written and the save says
so. Log forwarding needs no change to the compose file: the backend already
reaches the network through which alerts leave.

### Added

- **Upstream proxy** (Settings > Proxy engine): the proxy forwards every
  request, HTTPS included, to another proxy, with an optional Basic login,
  except those to the domains listed to go direct. While it is down,
  requests fail rather than go out direct. Its password is stored encrypted
  and written in clear only to the new `proxy-secrets` volume, shared by the
  backend and the proxy and by no other container.
- **Log forwarding to a syslog server or SIEM** (Settings > Logs and
  privacy): the access log (blocked requests, every request, or none) and
  the admin audit log, as RFC 5424 syslog or JSON lines, over UDP, TCP or
  TLS (certificate checked against the system's roots). Events wait in a
  queue of 10,000 while the target is slow or down and go when it is back;
  past that they are dropped and counted. Client addresses are masked in
  GDPR mode, as everywhere else they leave the backend. A *Send a test
  event* button (`POST /api/log-forward/test`) and
  `spm_log_forward_*` metrics on `/metrics`.

### Fixed

- **"Never cache these domains" accepts `*.name`** as the name and its
  subdomains, as the settings check already did: the file Squid read had
  `.*.name`, which no destination matches.

## [3.32.1] - 2026-11-14

A configuration backup now survives a restore when client groups are in
use. Nothing is **BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** No schema or configuration change is needed. Take a new
backup after upgrading: a file made by an earlier version does not carry
the client groups, the WAF policy or where each list entry came from, and
restoring it puts every entry back for every client, as before (the restore
dialog says so).

### Fixed

- **A restored backup keeps each list's source and scope, the client groups
  and the WAF policy** (`backup_version` 3). Restore used to put every list
  entry under one new Restore source of scope global and the backup did not
  carry the groups or the policy: a list that blocked only a group's clients
  came back blocking every client, an allowlist-only group came back as no
  group at all, and the WAF policy stayed whatever it was. The backup now
  carries the list sources, each entry's sources, the client groups and the
  WAF policy; restore puts each entry back under its source, recreates the
  groups (a group of the same name is replaced) and writes the policy
  through the WAF's own check. Restoring the same file twice adds nothing.
  A file from an older version restores as before, and the response and the
  restore dialog say what it did not carry.

## [3.32.0] - 2026-11-14

The Analytics page shows what the proxy's cache did with the requests of
each day, and the backend's `/metrics` and the Grafana of the
`observability` profile count it by outcome. Nothing is **BREAKING** and
`X-API-Version` stays 1.

**Upgrade notes.** No schema or configuration change is needed. The daily
chart reads the access log already stored, so it shows the last 7 days as
soon as the new backend runs. The `spm_proxy_cache_*_total` counters start
at 0 when the backend starts. Grafana reads its dashboard providers only
when it starts: an install already running the `observability` profile
gets the Proxy cache dashboard after `docker compose restart grafana`.

### Added

- **What the cache did, per day** on the Analytics page: the client
  requests of the last 7 days, in requests or in bytes sent, by outcome
  (from the cache, checked with the server, fetched from the server, HTTPS
  tunnel, refused, other), and the share of the cacheable requests the cache
  answered. It is counted from the stored access log, so a restart of the
  proxy does not empty it (`GET /api/analytics/cache-by-day`).
- **Cache metrics** on the backend's `/metrics`:
  `spm_proxy_cache_requests_total{outcome}` and
  `spm_proxy_cache_bytes_total{outcome}`, counted as the access log is
  ingested, and Squid's store (`spm_squid_cache_disk_used_bytes`,
  `spm_squid_cache_disk_capacity_bytes`, `spm_squid_cache_memory_used_bytes`,
  `spm_squid_cache_objects`, `spm_squid_cache_stats_age_seconds`).
- **A Proxy cache dashboard** in the Grafana of the `observability`
  profile, provisioned from `infra/grafana/provisioning/dashboards/`.

## [3.31.1] - 2026-11-14

The proxy starts when the dns or waf container has more than one address,
and the MCP image installs only hashed packages. Nothing is **BREAKING** and
`X-API-Version` stays 1.

**Upgrade notes.** No schema or configuration change is needed.

### Fixed

- **Squid starts when the dns or waf container is on more than one network
  shared with the proxy** (#619, thanks to @wentura77). `getent hosts`
  prints one line per address: the second dns address landed alone after
  `dns_nameservers`, and a WAF address on two lines broke the ICAP URL, so
  `squid -k parse` failed and the proxy kept restarting. The generator now
  writes every dns address on the `dns_nameservers` line and the lowest WAF
  address in the ICAP URL. The blacklist watchdog compares sorted address
  lists, so a change in the order of the records no longer regenerates the
  Squid configuration.
- **The MCP image installs its Python packages from hashed locks**
  (`mcp/requirements.txt`, `mcp/requirements-build.txt`, installed with
  `--require-hashes`) instead of resolving them from PyPI at build time.
  The wheel is built in a separate stage, so the build backend is not in
  the final image.
- `golang.org/x/crypto` v0.59.0 in the backend.

## [3.31.0] - 2026-11-13

The WAF's rules run on RE2 by default: a 1 MiB body is inspected about five
times faster, at the cost of about 83 MiB more memory at rest. Nothing is
**BREAKING** and `X-API-Version` stays 1.

**Upgrade notes.** No schema or configuration change is needed. An install
that sets `WAF_REGEX_ENGINE` keeps its value; to keep Go's `regexp`, set
`WAF_REGEX_ENGINE=go` in `.env`. A WAF container limited below the shipped
256 MiB should be checked before upgrading: at rest it now holds about
132 MiB.

### Changed

- **The WAF's rules run on RE2 by default** (`WAF_REGEX_ENGINE=re2`): RE2
  compiled to WebAssembly and run in-process, for the built-in rules and
  the Core Rule Set's operators. Measured through the proxy with the shipped
  limits (256 MiB, 0.5 CPU): a 1 MiB body is inspected in 0.2 s instead of
  1.0 s, and the WAF holds about 132 MiB at rest instead of 49 MiB; with 128
  concurrent 1 MiB uploads its anonymous memory peaked at 227 MiB, under the
  inspection budget, and it was never killed. Before the switch the two
  engines gave the same verdict on 125,952,224 comparisons of the evaluation
  corpus and 43,041 of real traffic. `WAF_REGEX_ENGINE=go` keeps Go's
  `regexp`; CI runs the WAF suite on both.

## [3.30.3] - 2026-11-13

A security fix release. A client that abandons responses can no longer turn
off response inspection for every client
([GHSA-5x8j-5w4m-cw59](https://github.com/fabriziosalmi/secure-proxy-manager/security/advisories/GHSA-5x8j-5w4m-cw59)).
Only the proxy changes behaviour; the other images change only their
version. Nothing is **BREAKING** and `X-API-Version` stays 1.

Until you can upgrade, `icap_service_failure_limit -1` in
`config/custom_squid_extra.conf`, followed by a restart of the proxy
container, closes it.

### Security

- **A client that abandons responses can no longer turn off response
  inspection for every client** (GHSA-5x8j-5w4m-cw59). Squid counts a
  transaction the client abandons as a failure of the WAF's ICAP service
  and, after more than ten, suspended the service for 180 seconds. Eleven
  plain-HTTP downloads closed after their headers turned off RESPMOD, which
  passes when suspended, so every response from every client went
  uninspected for three minutes; `apt` resuming partial downloads did it in
  normal use. Request inspection was not affected. The generated
  configuration sets `icap_service_failure_limit -1`, so neither service is
  ever suspended; with the WAF unreachable each request still fails closed.
  `config/custom_squid_extra.conf` can set another value. Measured with
  Squid 7.7: before, twelve abandoned downloads suspended RESPMOD; after,
  none did.

## [3.30.2] - 2026-11-11

A security fix release. Concurrent requests with large bodies can no longer
exhaust the WAF's memory and stop the proxy for every client
([GHSA-pm3j-qqmg-pf88](https://github.com/fabriziosalmi/secure-proxy-manager/security/advisories/GHSA-pm3j-qqmg-pf88)).
Only the WAF changes behaviour; the other images change only their
version. Nothing is **BREAKING** and `X-API-Version` stays 1.

Until you can upgrade, `icap_service_failure_limit -1` in
`config/custom_squid_extra.conf`, followed by a restart of the proxy
container, shortens the outage from three minutes to seconds.

### Security

- **Concurrent large request bodies can no longer exhaust the WAF's memory
  and stop the proxy for every client** (GHSA-pm3j-qqmg-pf88). Each
  inspection holds the body, up to 1 MiB, and several working copies of it,
  and nothing bounded how many ran at once: 64 concurrent 1 MiB uploads took
  the WAF past its 256 MiB limit and the kernel killed it. With REQMOD
  fail-closed (the default) Squid then suspended the ICAP service and every
  request from every client got 500 for about three minutes, repeatable by
  anyone who can use the proxy. The WAF now inspects bodies within a memory
  budget sized from the container's limit (about 10 MiB of bodies with the
  default regex engine, 7 MiB with re2); a body waits for room while holding
  only Squid's preview, and after 30 seconds a request is refused with a 503
  (passed uninspected with `WAF_FAIL_OPEN=1`) and a text response passes
  after the checks that need no body. Requests without a body never wait.
  The Go runtime's soft memory limit is 90% of the container's unless
  `GOMEMLIMIT` is set. Measured with 128 concurrent 1 MiB uploads: before,
  the WAF was killed; after, it peaked at 183 MiB on the default engine and
  was never killed on either engine. `/metrics` adds
  `waf_inspect_budget_bytes`, `waf_inspect_budget_used_bytes`,
  `waf_inspect_budget_waited_total` and `waf_inspect_budget_over_total`.

### Changed

- `SECURITY.md` names 3.30.x as the supported line; it still said 3.18.x.

## [3.30.1] - 2026-11-11

A domain taken out of the DNS sinkhole right after another change could stay
blocked for every client until some later change.

### Fixed

- **The DNS sinkhole follows every change, also two in the same second.**
  The dns container decided whether the sinkhole file or the reload signal had
  changed by comparing whole-second modification times, so a second write in
  the same second was never seen and dnsmasq kept the previous list. A domain
  pasted and then set to **Groups only**, removed, or allowed within the same
  second stayed at 0.0.0.0 for every client, blocked with the reason
  `domain_blacklist_dns` instead of the rule that should apply. The watchdog
  now compares the file itself (inode, size and time) and the content of the
  reload signal, which the backend writes in nanoseconds.

### Changed

- `scripts/canary.sh` takes `CANARY_TRACK`: `main` (the default, as before)
  aligns the deployment to `origin/main`; `release` aligns it to the newest
  `vX.Y.Z` tag in numeric order, never a release candidate, and refuses to run
  rather than fall back to main when there is no release tag. Use `release` for
  a standing deployment other machines depend on. The verdict file records the
  track.
- UI dependencies updated (axios 1.21.0, react-router 8.5.1, vitest 5.1.0 and
  nine more patch and minor updates).

### Upgrade notes

- No schema change and no configuration change. Pull the new images and
  restart, or rebuild from source.

## [3.30.0] - 2026-11-11

Client groups: some devices get their own lists, set hours or only the
allowlist, on top of the policy every client gets. Devices set themselves up
at `/setup` without a login, and an entry stays on a list while any source
still lists it.

### Added

- **Client groups.** A group is a set of devices by address or network
  (IPv4 or IPv6) with restrictions on top of the global policy: lists that
  apply to the group only, a time window (days and a window within one day),
  and allowlist-only egress. A group only tightens: the global lists, the DNS
  sinkhole and every other rule still apply to its members, and a device in
  two groups gets both. Set them up on **Clients**, under **Client groups**,
  or with `/api/client-groups`. Blocked requests are logged with the reasons
  `group_list`, `group_time` and `group_egress`. See the client groups guide.
- **Lists for groups only.** On Blocked IPs and Blocked domains, a source's
  **Groups only** switch (or `PUT /api/{ip,domain}-blacklist/sources/{id}/scope`)
  takes its entries off the global lists and the DNS sinkhole; the proxy
  enforces them for the groups that use the source, one ACL per source
  however many groups use it. An entry a global source also lists stays
  blocked for everyone.
- **`/setup`**, the page a device opens to configure itself, without signing
  in: the proxy address, the PAC URL and the steps for Windows, macOS, iOS,
  Android and Linux. With SSL inspection on it also offers the CA certificate,
  its SHA-256 fingerprint and expiry, and the steps to trust it. Settings >
  Overview > Connect a device shows the same.
- `GET /api/client-setup` and `GET /api/client-setup/ca.crt`, answered without
  a login; nginx serves the certificate at `/ca.crt` on ports 8011 and 8443.
  They carry nothing a client of the proxy does not already see; the CA key
  is never served.
- `PAC_FALLBACK_DIRECT` on the web container (see Changed).

### Changed

- **The PAC file no longer ends with `; DIRECT`.** While the proxy is down, a
  device using it stops instead of going out unfiltered.
  `PAC_FALLBACK_DIRECT=true` puts the fallback back; any other value than
  `true` or `false` stops the web container. A browser that cannot fetch the
  PAC file at all still connects directly, so egress must also be enforced on
  the network.
- **An entry stays on a list while any source still lists it.** Every other
  source of an entry is recorded (a second list, a paste, a Popular list, a
  country, a preset, the same entry added on its own). Removing a source
  removes only the entries no other source lists; the others stay under one
  of theirs. Before, an entry belonged only to the source that added it
  first, and removing that source removed it even while another list still
  held it. A restore does not count as another source.
- **BREAKING:** `POST /api/ip-blacklist`, `/api/domain-blacklist`,
  `/api/ip-whitelist` and `/api/domain-whitelist` with a value already on the
  list answer `200` (`data.already_listed: true`, `data.recorded_by_hand`)
  instead of `400`, and record the list's manual source as another source of
  the entry. `X-API-Version` stays 1: no route, field or other status code
  changes, and a caller that treated the `400` as "already there" reads the
  same fact from `already_listed`.
- `DELETE /api/{list}/sources/{id}` answers `kept` next to `removed`, and the
  import answers `also_listed`. `GET .../sources` counts an entry under every
  source that lists it and carries each source's `scope`.

### Fixed

- With SSL inspection or TLS peek on, a proxy started on an empty cache
  volume never served: the entrypoint ran `squid -z` as the `proxy` user,
  which cannot read the CA key, so the cache directories were never created
  and Squid restarted forever. It runs as root now, like Squid itself.
- The proxy image installs `apt` and `libapt-pkg7.0` 3.2.1ubuntu0.1
  (CVE-2026-109518, HIGH); the newest Ubuntu 26.04 base still ships 3.2.0.
- The backend and WAF images build with Go 1.27.4 (GO-2026-6859 in
  `net/http`, reached from the backend's handlers). The web image installs
  `libxslt` 1.1.43-r4 (CVE-2026-87636, CVE-2026-9947, HIGH), which the nginx
  base lags on. The Tailscale overlay moves to v1.104.4.

### Upgrade notes

- The schema moves to version 11 (10: the other sources of an entry; 11:
  client groups and the scope of a source). Both are one-way: an older
  backend runs on them, but its Remove batch fails on a source other entries
  also list. Back up `data/` before upgrading; see Rolling back in
  DEPLOYMENT.md.
- Devices that relied on the PAC file's direct fallback now stop while the
  proxy is down. Set `PAC_FALLBACK_DIRECT=true` to keep the old behaviour.

## [3.29.0] - 2026-11-04

Single sign-on: admins sign in to the dashboard with an OpenID Connect
provider, and the local password can be kept off the dashboard.

### Added

- Sign-in with an OpenID Connect provider (Authentik, Keycloak, Dex, Entra
  ID, Google and others), configured with the `OIDC_*` variables in `.env`
  and off while `OIDC_ISSUER` is empty. SPM uses the authorization code flow
  with PKCE and checks the ID token itself. `OIDC_ALLOWED_EMAILS` or
  `OIDC_ALLOWED_GROUPS` decides who may sign in, and nobody is let in by
  default. Everyone let in is an admin: SPM has no roles. A sign-in lasts
  `OIDC_SESSION_DURATION` (default `1h`) and is not renewed. Changing who may
  sign in, or turning OIDC off, ends every OIDC session at once. The audit
  log names the person as `oidc:<email>`. **Sign out** also signs out at the
  provider when it advertises an `end_session_endpoint`. With `OIDC_ISSUER`
  set, the backend refuses to start when the rest is wrong or missing, and
  says which variable. See the single sign-on guide.
- `OIDC_PASSWORD_LOGIN=false` keeps the admin password off the dashboard.
  Through the dashboard, the password sign-in answers `403` and does not count
  toward the lockout. Basic authentication, and the tokens and cookies a
  password sign-in issued, are refused there too. People signed in with the
  provider, and API tokens, are not affected. The password still works on the
  backend's own port, `127.0.0.1:5001`, as break-glass. The setting needs
  `OIDC_ISSUER`.
- `GET /api/auth/oidc`, `GET /api/auth/oidc/login` and
  `GET /api/auth/oidc/callback`, the public routes of the sign-in.

### Changed

- The backend refuses to start when `BASIC_AUTH_USERNAME` starts with
  `oidc:` or `token:`, the forms that name OIDC users and API tokens.
- `POST /api/change-password` answers `403` for a person signed in with the
  provider. `POST /api/logout` adds `logout_url` to its answer when the
  provider has one.

## [3.28.0] - 2026-11-04

Automation without the admin password: scripts, tools and the MCP server
sign in with tokens of their own, and the API describes itself in OpenAPI.

### Added

- API tokens, under **Settings > Admin and backup > API tokens** or
  `GET`/`POST /api/tokens` and `DELETE /api/tokens/{id}`. A token is sent as
  `Authorization: Bearer spm_<id>_<secret>`. Its scope is `read` (`GET` and
  `HEAD`) or `write` (any method). It expires after 90 days unless another
  expiry, or none, is chosen. No token reaches the token routes, the password
  and session routes, the database export and reset, the configuration
  backup and restore, the internal routes or the runtime profiles; such a
  call answers `403`. The value is shown once, and only a SHA-256 of its
  secret is stored. Changes made with a token are in the audit log as
  `token:<name>`, a wrong token counts against the client like a wrong
  password, and revoking one stops it at once. The table is created at
  start; nothing to do.
- `GET /api/openapi.json` (authenticated): an OpenAPI 3.1 description of
  every route the backend registers, built from its router, with the scope an
  API token needs on each operation (`x-spm-token-scope`). The lists,
  settings and access-log routes carry request and response schemas. The
  docs site publishes the same document as `openapi.json`.
- **Connect a device** has a **Linux server** tab: `/etc/environment`, apt,
  the Docker daemon's image pulls and a systemd service, each with the
  server's address filled in and its own copy button. The getting-started
  guide has the same steps.
- The MCP server, `spm-mcp` 0.4.0, signs in with `SPM_TOKEN`. With
  `SPM_MCP_READONLY=false` it registers the tools that change the proxy only
  for a write token, which it learns from `GET /api/session`. It is published
  to PyPI separately from this release.

### Changed

- `GET /api/session` answers `via: "token"` for an API token, with its
  `scope` and, when it has one, its expiry.
- `spm-mcp`: `SPM_USERNAME` and `SPM_PASSWORD` still work without
  `SPM_TOKEN`, with a warning, and will be removed in the next release.

### Fixed

- The **Linux** tab of **Connect a device** offered `export` lines for
  `/etc/environment`, which takes `NAME=value` lines only. It now names
  `~/.bashrc` and points to the Linux server tab.
- `GET /api/docs` reported `GET /metrics` and the WebSocket as needing
  authentication; neither goes through the auth middleware (the WebSocket
  checks its own single-use token).
- The authentication docs said that past the failed-attempt limit every
  request answers `429`; a login does, any other request answers `401`.

New routes and a new field; no route, field or status code is removed.
Nothing is **BREAKING** and `X-API-Version` stays 1.

## [3.27.0] - 2026-11-04

Lists in the format AdGuard Home and Pi-hole users already run, and a device
setup page that shows an address other devices can reach.

### Added

- Lists in adblock syntax import and refresh as they are meant.
  `||ads.example^` and `||ads.example^$important` give the name; lines that
  start with `!` or `[` (`[Adblock Plus 2.0]`) are comments. Exception lines
  (`@@`), lines with other `$` modifiers and lines with a path
  (`||ads.example/path^`) are refused and counted, not imported: SPM blocks
  whole names, so taking them would block more than the list means. Hosts
  files and plain lists read as before. On HaGeZi Pro, the adblock and the
  domains variants give the same 247,757 names.
- `PROXY_IP` is passed to the backend in both compose files, and
  `GET /api/status` reports it as `proxy_ip`. **Connect a device** shows it
  as the proxy address. Without it the page showed the host the dashboard was
  opened on, which is `localhost` on the server itself; it now warns when the
  address it shows is a loopback one, which no other device can reach.
- **Connect a device** shows the PAC URL (`http://<address>/wpad.dat`) with a
  copy button, and the iOS steps name the Automatic option.

### Changed

- The README and the getting-started guide describe running the published
  images (`deploy/docker-compose.prod.yml`) as well as building from source.

### Fixed

- The getting-started guide and `DEPLOYMENT.md` named the reconcile alert
  wrongly; it is `SPMWAFReconcilePushFailed`.

`GET /api/status` gains a field; no route, field or status code is removed.
Nothing is **BREAKING** and `X-API-Version` stays 1.

## [3.26.3] - 2026-11-04

A fix for lists imported from hosts files.

### Fixed

- A comment after an entry is no longer read as the entry. The list parser
  took the last field of a line, so a StevenBlack line such as
  `0.0.0.0 docs.pipenv.org # https://github.com/StevenBlack/hosts/issues/1635`
  blocked `github.com`, Dan Pollock's hosts file blocked the sites its
  comments name, and annotated lines (`198.51.100.0/24 ; SBL123456`) were
  dropped. A `#` or `;` after a space now starts a comment, and a hosts line
  gives the name after the address. Nothing to do: the next refresh of each
  list imported from a URL removes the wrong entries and adds the dropped
  ones. To apply it at once, remove the source under **Where the entries
  came from** and import its URL again.

No route, field or status code is removed. Nothing is **BREAKING** and
`X-API-Version` stays 1.

## [3.26.2] - 2026-11-03

Two fixes found reading a deployment with real traffic.

### Fixed

- The blocklist refresh and the egress provider refresh are due an
  interval after their last run, read from the audit log, and no longer an
  interval after each start of the backend. A backend restarted more often
  than the interval (an update, a reboot, a daily rebuild) never refreshed
  its lists. A run that is due, or a list never refreshed, now starts two
  minutes after the backend does, and a change of the settings applies
  within 30 minutes.
- The generated `squid.conf` no longer has `dns_v4_first`, which Squid 7
  logged as an obsolete `ERROR` on every start, and writes
  `pipeline_prefetch 1` for the deprecated `on`. No behaviour changes.

No route, field or status code is removed. Nothing is **BREAKING** and
`X-API-Version` stays 1.

## [3.26.1] - 2026-11-03

The images of 3.26.0, with the web image fixed. 3.26.0 published only its
dns image: the release scan found two HIGH findings in the web image, its
gate left that image untagged, and the other images of the run stopped
with it. Install or upgrade to 3.26.1; everything under 3.26.0 below is in
it.

### Security

- The web image installs libexpat 2.10.0, which fixes CVE-2026-117610 and
  CVE-2026-118370. The nginx base image ships 2.9.0.

## [3.26.0] - 2026-11-03

A release for the people who watch the network, not only the requests.

- **Client trajectories.** Some WAF signals describe the client rather than
  the request: a typosquatted name, a generated name, regular check-ins, a
  TLS name other than the one asked for, secrets or data on the way out.
  The WAF now sends them to the backend, scored or matched in Log only. The
  backend reads each client's day of signals as a trajectory. Analytics
  lists them, the Overview names the clients of the last 24 hours, and a
  new alert says so once per client and day.
- **Blocklist refresh.** The refresh keeps every imported list in step with
  its feed: it adds what is new and removes what the feed dropped. A feed
  that reads nothing, or less than half its entries, is held. A list with a
  failed feed is not pruned.
- **Alerts.** The proxy down and back, a blocklist feed that failed and a
  new version now reach the alert channels. The Alerts page says what each
  channel answered.
- **The WAF's state.** The Overview says when the WAF blocks nothing (Log
  only) or keeps an old policy after a failed reload. Settings > Inspection
  shows what the WAF runs, category by category.
- **Access log and Analytics.** The access log takes a time range. Analytics
  shows the hosts asked for most. The Services line lists the Squid
  advisories behind its count.
- **Security.** vite 6.4.5 for the documentation site and minimatch 11.0.3
  for the UI lint toolchain close two Dependabot alerts. Neither reaches the
  shipped images.

No route, field or status code is removed. Nothing is **BREAKING** and
`X-API-Version` stays 1.

### Added

- Client trajectories.
  - The WAF posts the signals of each inspected request to
    `POST /api/internal/signals`: the categories of the three phases,
    scored or Log only, the first of each category per client every 10
    minutes. They have their own queue, so they never push a block alert
    out. `/metrics` counts them by result (`waf_signals_total`) and failed
    deliveries by reason (`waf_signals_failed_total`).
  - The backend stores one row per signal (`waf_signals`) and notifies
    nobody. Every minute it reads each client's signals as trajectories
    (`waf_trajectories`). Two rules apply within 24 hours:
    - a later phase after an earlier one, with at least one signal that is
      not probabilistic;
    - three distinct signals.

    Each client has one trajectory a day.
  - `GET /api/waf/trajectories` lists them and `GET /api/waf/trajectories/{id}`
    returns one, with the client's signals in its window.
  - Analytics > Client trajectories shows each client with its stages and,
    in a drawer, its signals in order. The Overview shows a notice for the
    last 24 hours.
  - `waf_trajectory` (`warning`, grouped by client) is raised once per
    trajectory. `notify_waf_trajectory` switches it off.
  - In GDPR mode the signals are not stored, so no trajectory is read: a
    masked address is a network. Trajectories stored before are shown
    masked, and their alert names the network.
  - The WAF guide explains the phases and the rules.
- System events alert: `proxy_down`, `proxy_up`,
  `blocklist_refresh_failed`, `update_available`, switched by
  `notify_system` and not grouped. `GET /api/notifications/status` reports
  what each channel answered since the backend started, and the Alerts page
  shows it.
- `GET /api/waf/status`: what the WAF runs (engine, threshold, regex engine,
  policy mode, rule counts). Settings > Inspection lists the categories and
  whether each scores, only logs or is off.
- `GET /api/logs` and the export take `since` and `until`. The Logs page has
  From and Until.
- `GET /api/analytics/top-destinations`: the 20 hosts asked for most in the
  last 7 days, with the blocked count.
- `GET /api/audit-log?q=`: text search in the user, action, target or
  details.
- A default-deny block offers "Allow this destination".
- wafeval replays timelines per client (`-timeline`) and reads them as
  trajectories (`-correlate`). A corpus tool writes timelines of real
  traffic and of Fox-IT Cobalt Strike beacons.

### Changed

- The blocklist refresh syncs every imported list, built-in feeds and lists
  imported from a URL alike, with its feed. It removes the entries the feed
  dropped, with the guards above. It writes in windows, so the access log
  tailer is not starved. Each source shows when it was last refreshed and
  what happened.
- The backend's per-address rate limit does not count the WAF's calls to
  its internal routes with the service token. The WAF retries a `429`
  (`waf_notify_failed_total{reason="rate_limited"}` after the retries)
  instead of dropping the alert.
- Protection coverage and the Overview say when the WAF is in Log only or
  runs an old policy after a failed reload.
- Allowed hours are labelled UTC, the clock Squid applies them on, and the
  page gives them on the viewer's clock.

### Fixed

- The pattern tester reads the newest requests, not the oldest SQLite
  reached first.
- Global search says when it could not search instead of "No results".
- The setup wizard says when skipping was not saved.
- Live rows of the access log wait while the pointer or the keyboard focus
  is on the table, so the row aimed at is the row opened.
- The proxy config generator appends the HTTPS inspection block directly; no
  behaviour change.

## [3.25.0] - 2026-10-31

A detection release for HTTPS without SSL bump.

- **TLS server names.** A new setting, Settings > Inspection > Read TLS
  server names without decrypting (off by default), has the proxy read the
  server name in each client's TLS handshake and let the connection through
  still encrypted. The WAF checks that name:
  - against the `CONNECT`'s host;
  - with its SSRF, DGA and typosquat checks.

  It also records each client's JA4 fingerprint, with no score.
- **Detection.** The WAF decodes base64 values for its traversal, path and
  command injection rules. The DGA and typosquat checks skip special-use
  top-level domains.
- **Documentation.** A new page gives the WAF's coverage by context.
- **Security.** follow-redirects 1.16.2 closes CVE-2026-116689 in the UI.

No route, field or status code is removed. Nothing is **BREAKING** and
`X-API-Version` stays 1.

### Added

- With TLS server names on, the WAF takes the JA4 fingerprint of each
  client's TLS ClientHello. It adds no score. Per client address it keeps
  the fingerprints seen since it started (bounded), and logs each new pair
  with the `CONNECT`'s User-Agent. `/metrics` counts:
  - the handshakes fingerprinted;
  - those that did not parse;
  - a client showing a new fingerprint after another one.

  The fingerprint reproduces the JA4 README example exactly. End to end
  through the proxy:
  - curl, `openssl s_client` and Python each keep one fingerprint across
    connections;
  - `openssl s_client` and Python share one (the same OpenSSL and the same
    defaults, no ALPN).

- Settings > Inspection > Read TLS server names without decrypting
  (`tls_peek_enabled`, off by default). The proxy reads the server name in
  each client's TLS handshake (`ssl_bump peek`, then `splice`) and passes it
  to the WAF, which checks it as described below. Nothing is decrypted and
  clients need no certificate.
  - A connection that is not TLS passes uninspected.
  - The access log keeps one line per connection, except for a `CONNECT`
    without `Host`, which is logged twice, and a connection on which the
    client never sends a byte, which is not logged.
  - Measured end to end with the generated configuration and the WAF:
    - a name other than the `CONNECT` host passes, scored 5 and counted;
    - a generated-looking name in its place is blocked;
    - SSH-like traffic to port 443 passes.
  - The config contract check now also requires every settings marker file
    the backend writes to have a reader in the proxy or DNS service.

- The WAF reads the TLS server name of a `CONNECT` when Squid sends it. With
  `ssl_bump peek` and then `splice`, Squid passes a `CONNECT` through REQMOD
  a second time, with the server name and the client's first bytes in the
  ICAP headers `X-SPM-SNI` and `X-SPM-Client-Hello`.
  - A server name other than the `CONNECT`'s host scores 5 (`TLS-SNI-001`,
    category `TLS_SNI_MISMATCH`), and the SSRF rules and the DGA and
    typosquat checks read that name. With either of those it blocks.
  - The second pass is not counted again as a request or in the per-client
    heuristics.
  - `/metrics` counts the passes, the tunnels that were not TLS and the
    mismatches.
  - Measured with `wafeval` on 45,665 `CONNECT`s that hide an attack host in
    the server name (45,663 inspected; 2 go to LAN hosts, which the WAF
    does not inspect): 100% of those inspected signalled; blocked 5.13% of the DGA set, 0.09% of
    the phishing set and 0.12% of the Cobalt Strike set. 270,329 `CONNECT`s
    whose server name is their host signalled nothing. No configuration
    sends the headers yet.

- A documentation page, WAF coverage, gives for each context (HTTPS
  without SSL bump, requests and responses with it) what each detector
  caught and how often it fires on benign traffic, measured on public
  datasets. Without SSL bump the WAF blocks none of the DGA, phishing or
  Cobalt Strike hosts; the DGA check signals 5.13% of a DGA set. With SSL
  bump, 0.08% of Cobalt Strike beacon requests are blocked.
- The WAF coverage page gives the context with TLS server names on. In it,
  a `CONNECT` that hides an attack host in its server name is signalled
  every time, and blocked when that name also fails a check of its own:
  5.13% of the DGA set, 0.09% of the phishing set and 0.12% of the Cobalt
  Strike set. A server name equal to the host signals nothing, on 270,102
  records.
- `wafeval` reports, per dataset, context and label, on how many records
  each detector scored, under the block threshold too (`signals`,
  `signal_records`).
- The configuration guide says what HTTPS inspection does to traffic on port
  443 that is not TLS: the proxy accepts the `CONNECT` and closes the
  connection, so SSH to `ssh.github.com:443` through the proxy fails. It
  gives the `custom_squid_extra.conf` line that lets such connections through
  uninspected (`on_unsupported_protocol tunnel all`); the config generation
  test checks that Squid accepts that line with the SSL-bump block.

### Fixed

- The DGA and typosquat checks skip a name under a special-use top-level
  domain (`.invalid`, `.test`, `.example`, `.localhost`, RFC 6761): nobody
  registered it, so it is neither a generated domain nor a lookalike.
  Clients send `this-url-does-not-exist-<uuid>.invalid` as a probe, and the
  DGA check flagged 26 of 182 hosts in a real traffic sample. All of them
  were that probe; it flags none now. No verdict changed on the labelled
  corpora.

- The WAF decodes a value sent as base64 in the URL or in a body argument
  and matches what it decodes to with its traversal, path manipulation and
  command injection rules: `Li4vLi4vZXRjL3Bhc3N3ZA==`, `../../etc/passwd`
  in base64, reached an application that decodes it with nothing for the
  rules to read. The other categories do not read a decoded value, where a
  word, a name or a JWT's JSON would be misread, nor do CMDi-003 and
  CMDi-004, whose few bytes an image sent as base64 holds by chance; header
  values are not decoded. On the labelled corpora 85 more attacks are
  caught, with no new false positive in 258,465 Tranco requests. Inspecting
  a form or JSON body takes 7% to 9% longer.

## [3.24.0] - 2026-10-30

A detection release for the WAF. The built-in rules detect server-side
template injection (new category `TEMPLATE_INJECTION`), match the URL, each
request header and each body argument on its own instead of one string, read
IIS `%uXXXX` escapes and overlong UTF-8 decoded, and catch the path
traversal shapes that got past rules written for `../../`. The rule count
goes from 172 to 179. One change for a WAF policy: DirT-001 now also reads
`..\..\`, so an exception that names only DirT-002 no longer lets a
backslash traversal through; name DirT-001 as well. No route, field or
status code is removed. Nothing is **BREAKING** and `X-API-Version` stays 1.

### Fixed

- The WAF decodes two encodings path traversal is written in before its
  rules read a request: IIS's `%uXXXX` escapes (`..%u2216..%u2216`), with
  the separator lookalikes the payloads use read as `/` or `\`, and
  overlong UTF-8 (`%e0%80%ae` and the other forms of `.` in too many bytes).
  On the labelled corpora 51 more path traversals are caught, with no new
  false positive.
- The WAF's traversal rules read the shapes a payload takes to get past a
  rule written for `../../`: DirT-001 reads two steps up or more with either
  separator, a run of them, `./` between the steps or more than two dots
  (`..//..//`, `..\/..\/`, `...\...\`); DirT-003 reads a file under `etc`
  with either separator and adds `issue`, `hostname` and `os-release`;
  DirT-005 reads a run of separators; the new DirT-010 reads a drive letter
  before `windows`, `winnt`, `inetpub`, `xampp`, `wamp` or
  `users\administrator`, and leaves the `C:\fakepath` a browser sends for an
  upload alone. On the labelled corpora 72 more path traversals and file
  inclusions are caught, with no new false positive.

### Changed

- The WAF's built-in rules match the URL and each request header on its
  own, and a form, JSON or multipart body argument by argument, instead of
  one string: a pattern no longer runs from one header or argument into the
  next. A benign JSON document of 512 KiB or more was blocked, SQLi-003
  reading an "update" in one field and a "set" in another and SSRF-007
  reading `"qty":22` as a port. A body that does not parse, or goes past
  the limits, is matched whole, as before. The input normalizer skips the
  steps that cannot change an input (proven equivalent on 300,000 strings),
  which makes a text body 8% to 16% faster to inspect.

### Added

- The WAF detects server-side template injection with its built-in rules:
  an expression inside template delimiters, Jinja and Twig `{{ }}` and
  `{% %}`, Spring and Freemarker `${ }` and `#{ }`, Thymeleaf `*{ }`, Razor
  `@( )`, ERB and JSP `<% %>` (category `TEMPLATE_INJECTION`, rules
  SSTI-001 to SSTI-006). A bare name or a dotted path inside them, as ad-tech
  URLs and pasted configuration carry (`{{US_PRIVACY}}`,
  `${CRITEO_USER_ID}`, `{{ secrets.AWS_SECRET }}`), is not matched, and the
  category only observes on a `text/plain` body. On the labelled corpora,
  template injection caught goes from 327 to 1,549 of 1,600 requests with
  no new false positive in 258,465 Tranco requests.

## [3.23.0] - 2026-10-30

A small feature release for the WAF. `WAF_REGEX_SHADOW=1` runs every rule
match on the regex engine not in force too and counts each different
answer, with no effect on the verdicts: with the default engine it shows on
real traffic whether `WAF_REGEX_ENGINE=re2` would answer the same. `/health`
gains `regex_shadow` and `/metrics` two counters when it is on; no route,
field or status code is removed. Nothing is **BREAKING** and
`X-API-Version` stays 1.

### Added

- `WAF_REGEX_SHADOW=1` runs every rule match on the other regex engine too,
  for comparison only: the verdict stays the one of `WAF_REGEX_ENGINE`, and
  a different answer is counted in `waf_regex_shadow_disagreements_total` by
  rule and logged with the rule, the two answers, the input's length,
  whether it is valid UTF-8 and a prefix of its SHA-256, never its content,
  at most 20 lines a minute. It covers the built-in rules and the Core Rule
  Set's `rx` operator. With `go` in force it shows, on real traffic and with
  no risk to the verdicts, whether `re2` would answer the same. `/health`
  says whether it is on (`regex_shadow`); an unknown value stops the WAF.

## [3.22.0] - 2026-10-30

A performance release for the WAF. With the default engine it reads a
request body in about a third of the time, with the same verdicts on every
corpus measured: the rules the pre-filter could not gate on now run only
when the input has what they need. `WAF_REGEX_ENGINE=re2` runs the rules on
RE2 compiled to WebAssembly, 1.8 to 4.2 times faster again on bodies, for
about 55 to 80 MB more memory; it is an option, off by default. `/health`
gains `regex_engine` and `waf_engine_info` a `regex` label; no route, field
or status code is removed. Nothing is **BREAKING** and `X-API-Version`
stays 1.

### Added

- `WAF_REGEX_ENGINE=re2` runs the WAF's rules on RE2 compiled to
  WebAssembly (go-re2, run in-process by wazero): the built-in rules, and the
  Core Rule Set's `rx` operator, with `pm`, `detectSQLi` and `detectXSS` from
  coraza-wasilibs. On benign bodies of 4 KiB to 1 MiB it reads a request
  1.8 to 4.2 times faster than Go's `regexp`, for about 60 MB more memory.
  RE2 matches nothing on a byte that is not valid UTF-8, where Go reads
  U+FFFD, so a stray byte inside an attack would have let it through: the
  input reaches RE2 with each such byte as U+FFFD, for the built-in rules and
  for `rx`, whose value has been through the rule's transformations. The
  default stays `go` until `re2` has run on real traffic with the same
  verdicts. `/health` (`regex_engine`) and `waf_engine_info` (`regex`) name
  the engine in force, and it is part of the ICAP ISTag.

### Changed

- The WAF reads a request body in about a third of the time with its
  built-in rules: 26 ms instead of 72 ms for 64 KiB of text, 0.42 s instead
  of 1.2 s for 1 MiB, and 62% to 75% less across text, form and JSON bodies
  of 4 KiB to 1 MiB. The 38 rules with no literal the pre-filter could gate
  on, which ran on every input, now run only when the input has what they
  need: a character, a run of digits or letters, a short word. On 552,501
  labelled records every verdict is the same.

## [3.21.0] - 2026-10-30

A feature release for the WAF policy. A WAF block in the access log now
shows the rules that added to its score, and each can become an exception
for the host, the path or, for a Core Rule Set rule, the argument it
matched, or be left to log only. Settings > Inspection shows and edits the
policy file. The backend writes a new version only after the WAF has
accepted it, and refuses a change made from a version that is no longer the
file's. The API gains `/api/waf/policy`, `/api/waf/events/{id}` and
`event_id` on access log rows, and the WAF's block alert gains fields; no
route, field or status code is removed. Nothing is **BREAKING** and
`X-API-Version` stays 1.

### Added

- The WAF policy file can be edited through the API: `GET` and `PUT
  /api/waf/policy`, `POST /api/waf/policy/exceptions` and
  `POST /api/waf/policy/observe-rules`. The WAF checks every new version
  first (a new management route, `POST /policy/validate`), and nothing is
  written that it refuses or while it cannot be reached; the file is then
  written readable by the WAF, reloaded and audited (`update_waf_policy`,
  `add_waf_exception`, `observe_waf_rule`). A `PUT` carries the digest of
  the file it was edited from and is refused with `409` when the file
  changed since. The backend service now gets `WAF_POLICY_FILE` too.
- The access log shows what the WAF matched on a WAF block: which half
  blocked, its score, the categories, and each rule that added to the score,
  with an exception for the host, the path or, for a Core Rule Set rule, the
  argument it matched, or "Log only, every host". Settings > Inspection has a
  WAF policy section: block or log only, the exceptions with their comments,
  and the rules and categories left to log only, each removable. Every change
  is confirmed first and saved as a new version of the policy file. The
  Audit page writes the three policy changes as sentences, and the Core Rule
  Set's categories are named in words ("SQL injection (Core Rule Set)")
  instead of "Crs sqli".
- The backend keeps what the WAF reports about each block, pruned with the
  access log, and `GET /api/waf/events/{id}` returns it. An access log row
  of a WAF block carries its `event_id`. The WAF's block alert, sent to
  `/api/internal/alert` and on to webhooks, adds `host`, `path`,
  `blocked_by` (`spm` or `crs`), `crs_score`, `scoring_rules` (the rules
  that added to a score; `rules` also names the observed ones) and, for a
  Core Rule Set block,
  `crs_targets`: the argument each scoring rule matched, in the form a policy
  exception takes (`ARGS:pwd`).

### Fixed

- A Cloudflare image URL whose option list starts with `onerror=redirect`
  (`/cdn-cgi/image/onerror=redirect,width=640/...`) is no longer blocked by
  the built-in rule XSS-003. Only that exact option, in the option list of a
  path that starts with `/cdn-cgi/image/`, is left out of what the rules
  read; any other `onerror` value, the image source and the query are
  inspected as before.

### Internal

- **The canary waits for Squid to reach a recreated WAF.** A WAF container
  recreated by an update can get a new address, and until the watchdog
  rewrites `squid.conf` Squid answers every request with a 500 carrying
  `X-Squid-Error: ERR_ICAP_FAILURE`. The canary took that for a missed block
  after the v3.20.0 update. It now retries that answer like no answer, up to
  `PROBE_ATTEMPTS`, and reports "WAF unreachable" if it persists; an
  origin's own 500 is still a verdict and is never retried.

## [3.20.0] - 2026-10-30

A feature release for the WAF. It runs the OWASP Core Rule Set 4.25.0
(Coraza 3.8.1, paranoia level 1, configured for an egress proxy) after its
built-in rules, and data leak prevention, financial data and cloud secret
rules alert without blocking by default. A policy file,
`/config/waf_policy.json`, leaves rules or the whole WAF to log only and
takes a single rule off one host, path or argument, reloaded without a
restart. A request the built-in rules let through can now be blocked by the
Core Rule Set: `WAF_ENGINE=legacy` restores the previous behaviour. The
WAF's `/health` gains fields and its `/metrics` new series; no route, field or
status code is removed. Nothing is **BREAKING** and `X-API-Version` stays 1.

### Added

- A WAF policy file, `/config/waf_policy.json` (`WAF_POLICY_FILE`), takes a
  single rule off one host, path or, for a Core Rule Set rule, one argument,
  so a false positive is switched off without switching off its category. It
  also leaves rules, categories or the whole WAF to log only (`mode:
  observe`, with `would_block` in the traffic log). The WAF re-reads the
  file every 5 seconds and on `POST /policy/reload`; an invalid file stops
  the WAF at start and is refused, with the policy in force kept, while it
  runs. `/health`, `GET /policy` and `/metrics` report the policy in force.

### Changed

- The WAF runs the OWASP Core Rule Set 4.25.0 (Coraza 3.8.1, paranoia level
  1) after its built-in rules on every request it can read: plain HTTP and,
  with SSL bump, decrypted HTTPS. A request is blocked when the built-in
  score reaches `WAF_BLOCK_THRESHOLD` or the Core Rule Set's inbound anomaly
  score reaches 5. `WAF_ENGINE=legacy` runs the built-in rules alone, as
  before. An unknown `WAF_ENGINE`, or a Core Rule Set that fails to load,
  stops the WAF with the reason in its log.
- Data leak prevention, financial data and cloud secret rules alert without
  blocking under the default engine: a match is logged and recorded in the
  traffic log with no score. `WAF_OBSERVE_CATEGORIES` sets the list; `none`
  makes them block again.
- `/health` reports the engine, and `/metrics` carries `waf_engine_info`.
- A Cloudflare image URL with `onerror=redirect` among its resizing options
  (`/cdn-cgi/image/.../`) is no longer read as an event handler by Core Rule
  Set rule 941120. The exclusion covers that path prefix only.

### Internal

- Tests and documents use example addresses and names only: the client
  addresses in the backend, WAF and UI tests and in the block-reasons design
  note move to `192.168.1.x`, and three comments no longer name a machine of
  the maintainer's own deployment.
- **The canary waits for the proxy after a restart instead of failing.**
  After the backend restarts it exports the lists, and the proxy's watchdog
  reconfigures Squid, which closes port 3128 for a few seconds. When the
  proxy container was not recreated its health status predated the restart,
  so the data-plane probes could land in that window and report no response
  as a failure (the first canary after v3.19.0). A probe with no response is
  now repeated, up to 10 times 3 seconds apart; an HTTP status is the verdict
  and is never repeated, so a missed block or a false positive still fails at
  once.

## [3.19.0] - 2026-10-29

A feature release for the web UI and the API behind it, from a review of its
pages: names, error states, phone layout, time zones and the words used for
blocks and exceptions now say what the system does. The API gains
the common-services presets (`GET /api/domain-whitelist/presets`,
`GET /api/domain-blacklist/presets`, `POST /api/{list}/presets/{id}`),
`include_subdomains` on `POST /api/egress-allowlist`, and `tz` on
`GET /api/logs/timeline`. Some responses carry new fields and some messages
are reworded; no route, field or status code is removed. Nothing is
**BREAKING** and `X-API-Version` stays 1.

### Changed

- **One name per allow concept, and one subdomain rule.** "Allowed",
  "whitelist" and "allowlist" named two different things. The exceptions to
  the blacklists, never blocked, are now the **IP exceptions** and **Domain
  exceptions** tabs; the list of what clients may reach while default deny is
  on is the **Default-deny allowlist** page. The UI no longer shows the word
  "whitelist", and the backend's list refusals and import messages use the
  new names ("is already on Domain exceptions"). Routes, `?tab=` keys and API
  paths do not change. A leading dot meant the name and its subdomains on the
  egress list, the name itself on Blocked domains and a refusal on the
  exceptions: the forms no longer ask for it. `POST /api/egress-allowlist`
  takes `include_subdomains` (default `false`, refused for an address); the
  entry is still stored, exported and listed as `.example.com`, and a leading
  dot in `entry` is still accepted. The Default-deny allowlist form has an
  "Include subdomains" checkbox and shows such an entry as its name with
  "Domain and its subdomains" beside it. Every form that takes domains says
  what a domain covers in the same words. The IP exceptions Enforcement card
  says that clients reach those addresses with default deny on, as the
  Default-deny allowlist page already did.
- **Every audit event reads as a sentence, in plain text.** The egress
  provider events showed their raw key and JSON (`egress_provider_disabled`,
  `telegram. {"kind":"catalog"}`); they now read "Turned off the provider list
  telegram", "Downloaded the provider list github" with its prefix counts,
  and so on. A settings save names each setting by its label with its old and
  new value ("Send alerts: off to on"), and a secret only as set or cleared.
  A key the page does not know is written in words with its details as
  fields, never as raw JSON. Events are plain text: they were blue pills, the
  colour of a link, that wrapped inside the pill when long.
- **The preset buttons say what is already on the list.** "+ Docker" read
  the same before and after Docker was added, and the DNS-over-HTTPS card
  never said whether its resolvers were blocked. Each common-services button
  now reads "+ Docker", "+ Docker (2 missing)" or, disabled, "Docker added";
  the DoH card says how many of its resolvers are blocked and offers "Block
  the other 2", or a disabled "All 14 blocked".
- **The audit log says what a settings save changed, and to what.** A save
  recorded the keys the request carried, before they were checked and with
  no value, so saving one field of a section read "Changed 8 settings" and
  whether alerts were switched on or off could not be told from the log. A
  save now writes a row only when it changed something, after the change is
  stored, naming the changed keys with their old and new values
  (`details.changes`); a secret is recorded only as set or cleared
  (`details.secrets`), never its value, and a value over 512 characters is
  cut and marked truncated. A save refused by validation writes no row.
- **A common-services preset is added in one request, under a source of its
  own.** "+ Docker" on Allowed domains (and "Block DoH resolvers" on Blocked
  domains) sent one request per domain from the page: each domain became a
  "Manual" entry, the audit log got one row per domain, and the preset could
  not be told apart from typed entries or removed on its own. The backend now
  holds the presets: `GET /api/domain-whitelist/presets` and
  `GET /api/domain-blacklist/presets` list them with the domains already on
  the list, and `POST /api/{list}/presets/{id}` adds the missing ones under a
  `preset` source ("Common services: Docker") with one `add_preset_<list>`
  audit event and one export. Schema version 9 rebuilds `list_sources` to
  allow that kind, keeping every source and its id; like the other versioned
  steps it is one-way (see DEPLOYMENT.md, Rolling back).
- **Settings and Analytics judge the configuration the same way.** The
  Settings menu showed 1 next to Overview, whose "Needs attention" list held
  4 items, and alerts switched off were orange in Analytics but grey in
  Settings. One model now decides: *needs attention* (it stops clients or
  gives false safety), *worth knowing* (a choice with a cost: HTTPS not
  inspected, alerts off, proxy login off), *on* and *unknown*. Settings,
  Overview lists the two kinds apart and the menu counts the first; the
  marks in both places differ by shape (triangle, hollow circle, filled
  circle, dashed circle) as well as colour, and Protection coverage has a
  legend. Alerts off is *worth knowing* on both pages.

### Fixed

- **The list re-send button says what it sends and when to use it.** On
  Blocked domains, "Rewrite the DNS list" exported every list, the proxy's
  included, and said neither that nor when it helps. It now reads "Send the
  lists to the DNS sinkhole and the proxy again", with "Use it when a change
  has not taken effect" under it; Settings, Maintenance calls the same action
  "Send the lists again". Its toast said "77,569 domains", the rows of the
  table, entries left out by Allowed domains included.
  `POST /api/maintenance/reload-dns` now returns in `data.domains` the
  entries the export gave the DNS sinkhole and in the new `data.left_out`
  those Allowed domains took out, both counted while the file is written, and
  the UI says both.
- **Block DoH resolvers is an ordinary button.** It was drawn red
  (danger-outline), the style kept for an action that removes or stops
  something; blocking the resolvers adds protection.
- **Every page writes a time the same way.** Seven formatters gave
  `01:34:30` next to `2026-10-28 23:51` in one list, and dates that wrapped
  under their time. Now one rule holds: the Access logs, the Audit log and
  a request's detail write every time whole (`2026-10-29 08:51:30`), today's
  too; lists and cards write `08:51` today, `Yesterday 23:51`, `Sun 25 23:55`
  in the last week and `2026-10-21 23:55` before, on one line. A tooltip
  gives the exact time with the zone, and the Access logs say which zone
  their times are in. A pasted or restored source still names its time to
  the second, so two pastes a minute apart read differently.
- **On a phone the Blacklists tabs stay on one line and the access log
  shows each request's destination and outcome without scrolling.** At 390
  px the four tabs took three lines; they are now one row that scrolls
  sideways and keeps the selected tab in view. The access log row put the
  outcome past the right edge, behind the time, client, request and result
  columns; on a phone each row is now the destination with, under it, the
  outcome, the time and the client, and the Result and Size columns are
  left out (the request details have them). The layout suite measures both
  at 390 px.
- **The access log shows the outcome of each request and the proxy result in
  words.** The column headed "Rule" said "Allowed" for every request no rule
  touched; it is now "Outcome": "Allowed", or the rule that blocked the
  request, which a screen reader hears as "Blocked by" the rule. The Result
  column read "200 TCP_TUNNEL" and "403 NONE_NONE"; it now gives the HTTP code
  with "HTTPS tunnel", "Refused by the proxy", "Fetched", "From cache" or
  "Not forwarded", and ", cut off" or ", timed out" when the transfer did
  not finish. A code it does not know is shown as it is, and the raw code
  stays in the request details and the tooltip. A DNS sinkhole row no longer
  shows its 0.0.0.0 answer where the HTTP code goes.
- **A client is labelled with its kind only when it is internal, public or
  mixed.** The access log and the client list wrote "Private network
  address" under every client, on two lines at 1440 px, though every client
  on a LAN is one. The tables now leave that kind out and still name an
  internal address, a public address or a mixed network; the request and
  client details keep every kind.
- **The Analytics WAF card says it counts matches, not blocks.** Titled
  "WAF categories", it listed the categories that matched a request, weak
  matches below the block threshold included, since the WAF started, on a
  page whose subtitle says "Last 7 days", and only its last line said how
  many requests were blocked (often 0). It is now "WAF rule matches", says
  "a match is not a block" and the blocked count in its description, and
  names each category in words with its kind (rule, heuristic, domain
  reputation, size limit) instead of the raw key (`SQL_INJECTION`,
  `HEURISTIC_BEACONING`).
- **The requests-per-hour chart counts the viewer's hours.** It grouped by
  UTC hour, so in a zone with a half-hour offset every hour began at half
  past: the axis read 12:30, 15:30, 18:30 in Asia/Kolkata and 04:30, 07:30
  in America/St_Johns. `GET /api/logs/timeline` takes `tz`, an IANA name
  (default UTC, as before), counts the requests per hour of that zone and
  returns with each hour its `start` in epoch seconds. The Overview asks for
  the viewer's zone.
- **One name per concept.** "Overview" names only the page at "/": the
  menu item that read "Dashboard" is now "Overview", the menu group that
  held it is "Insights", and the Settings section that was also called
  "Overview" is "Summary" (its address stays `/settings/overview`). A
  permitted request is "Allowed" everywhere; the client detail said "Not
  blocked". The two domain rules are named by where they block, "Domain
  blacklist (proxy)" and "Domain blacklist (DNS sinkhole)". These are the
  `reason_label` and `label` values the API returns (`reason` keys are
  unchanged): "Not blocked" is now "Allowed", "Domain blacklist" is
  "Domain blacklist (proxy)" and "Domain blacklist (DNS)" is "Domain
  blacklist (DNS sinkhole)". In "Most blocked destinations" a host blocked
  by two rules shows each rule with its count.
- **Finishing touches across Blacklists, Analytics and the access log.**
  - The Blacklists entries table leaves its Source column out while the
    list has one source or none; "Source not recorded" was on every row.
  - A network's kind says how much it covers, "Network, 1,024 addresses",
    instead of repeating its prefix ("Network /22").
  - Allowed domains reads "Blocked domains this list overrides" instead of
    "Blocked entries taken out".
  - Analytics' subtitle no longer says "Last 7 days" for the two sections
    that count something else; each section says its own window. The four
    smaller cards sit two by two (four in a row on the widest screens): at
    1440 px the fourth stood alone on its row.
  - "Load older" in the access log stops at the newest 1,000 rows and says
    how to reach older ones. Measured with the CPU slowed four times, a
    click took 104 ms at 1,100 rows and up to 248 ms at 3,100.
  - "Clear the access log" moved from the access log page to Settings,
    Maintenance, beside "Reset statistics", and each says what it does to
    the WAF's counters.
- **The Enforcement sections speak of the proxy and of limits.** Their rows
  read "Proxy (Squid)" and "Networks Squid loads", named
  `SPM_SQUID_DOMAIN_ACL_MAX` in a value and `SPM_DNS_BLOCKLIST_MAX_DOMAINS`
  under the limit, and put file names such as
  `ip_blacklist_acl_status.json` in "Not reported". The rows and paragraphs
  now say "the proxy" and "limit"; which program enforces each list, the files the proxy records and the variables
  that set the limits are under "How it works" in each section. The
  Overview's notices about the domain blacklist say "the proxy" too, and
  keep `SPM_SQUID_DOMAIN_ACL_MAX` where raising it is the way out.
- **Egress allowlist, Provider lists: the table fits at 1250 px and says
  what it does.** Seven columns ran 50 px past the card at 1250 px, cutting
  "Refresh now"; a list never downloaded said "Not downloaded yet" four
  times. Prefixes and IPv4 coverage are one Coverage column, the time and
  commit one Last download column, and "Not downloaded yet" is said once.
  A switched-off list offers "Download to preview" (it is only downloaded
  and counted) rather than "Refresh now". The text no longer says the
  catalog is "pinned to the latest commit on main": each download takes the
  newest commit and records it. "Shared network" is explained under the
  description and attached to every such badge: allowing a shared network
  allows every site and service it hosts.
- **The access log's live switch keeps one name.** The button was renamed
  "Live", "Paused", "Connecting" and "Reconnecting" as the connection
  changed, so a screen reader heard a different control each time. It is
  "Live updates", pressed or not, and a status line beside it says
  "Connected", "Connecting", "Reconnecting" or "Paused".
- **Error states say what is missing in words, with the request that failed
  as a detail.** They led with an endpoint: "Not reported:
  analytics/coverage did not answer.", "GET /api/cache/statistics did not
  answer.". Each now says what could not be shown ("What protection is on
  could not be read.") and, under it in smaller type, which request did not
  answer. A unit test fails on an error text that leads with the endpoint.
  The client detail shows its destinations whole, wrapped, instead of cut
  with the full name only in a tooltip.
- **Analytics reads the WAF figures from `GET /api/waf/stats`.** The page
  downloaded the whole dashboard summary every 30 seconds, 24-hour counts,
  top lists and recent blocks, for the one WAF card. It now asks the WAF
  endpoint, on the page's own refresh. `GET /api/waf/stats` answers a failure
  with `waf_status`, the reason in the words of the dashboard summary
  (`unreachable`, `auth_failed`, `error`), so the card still says when the
  WAF refuses the backend's credential.
- **The client detail states the window it counts, and the share blocked
  can be sorted.** The client list counts the last 7 days and the detail it
  opens counted every request ever logged, saying so only when the two
  numbers differed. `GET /api/clients/{ip}/details` takes `window=7d` (the
  list's window) or `window=all` (the default, as before) and says in
  `window` which it counted; another value answers `400`. The detail now
  counts the last 7 days, offers "All time", and always says which. The
  Share blocked column of the client list sorts, largest first.
- **The blocks-per-day chart can be read with any colour vision, and each
  rule keeps its colour.** Analytics stacked the rules in four reds stepped
  in lightness, 1.36 to 1.50:1 from each other, and handed the colours out in
  order to the rules present, so the WAF was the first red one week and the
  second the next. The chart now uses the Okabe-Ito hues, adjusted so that
  every two series stay apart under simulated protanopia, deuteranopia and
  tritanopia, and each rule has a fixed colour: the domain blacklist, the DNS
  sinkhole, the address and network rules, and the WAF with every other rule.
  Rules of one colour that blocked in the same week are one stack, named in
  the legend and counted one by one in the table. The 4 px floor that kept a
  small count visible applies to a day's whole bar, not to each rule: a day of
  10 blocks over 3 rules drew 12 px.
- **The Overview calls blacklist entries entries and links each figure to
  its rows.** "Rules in force, 50,772 IPs, 77,569 domains" summed table rows:
  the IP entries include networks the proxy merges before loading, and the
  domain entries include those Allowed domains takes out. The card is now
  "Blacklist entries", "50,772 IP and network entries, 77,569 domain
  entries", and opens Blacklists. "Client requests" no longer repeats "from
  N clients" next to the Active clients card. "Most blocked destinations"
  offered "Open analytics", a page that no longer lists destinations, and
  "Latest blocks" opened the unfiltered access log: both now offer "Open
  blocked requests", the access log filtered to blocked requests. Each
  destination opens the blocked requests to it, and each rule in Blocked by
  rule the requests it blocked.
- **Example values in fields read as examples.** The Egress allowlist form
  showed "acme-v02.api.letsencrypt.org" in its empty Destination field, in
  the same monospace as a typed value, so it looked already filled in. Every
  placeholder that shows an example value now starts with "e.g.", as the
  Blacklists form already did: the Egress allowlist and provider list forms,
  pasted and imported entries, the alert channels, cache and port exclusions,
  blocked file types and the rule tester. The Egress example is now
  "e.g. updates.example.com". A unit test reads every placeholder in the UI
  sources and fails on an example value without "e.g.".
- **The Overview's hourly chart writes no hour twice and marks its partial
  hours.** Its 24 hours span 25 hourly bars, the first and last covering only
  part of an hour, and the axis read 08:00 at both ends: the first 08:00 was
  the 8 minutes of yesterday after 08:52. The axis now starts with the
  window's own start ("Wed 08:52") and ends with "Now"; the first and last
  bars are drawn lighter and their tooltips name the minutes they cover
  ("08:52 to 09:00 only").
- **Blacklists, Where the entries came from: a source's URL is shown
  whole.** Feed URLs and the note on entries with no recorded source were
  cut with an ellipsis on their first line (two of three URLs at 1440 px,
  all of them at 1250). A URL now runs onto up to three lines and is a
  link to the list; the note reads "Added before sources were recorded".
  "Remove batch" no longer looks double-spaced: its two words were two
  flex items of the button, 6 px apart.
- **Blacklists, Enforcement: every value is aligned to the right edge.**
  "Networks Squid loads 32,215" carried its explanation inside the value, so
  the value dropped under its label and floated 93 px from the edge; "Limit
  1,000,000 entries (SPM_DNS_BLOCKLIST_MAX_DOMAINS)" wrapped onto two lines
  under its label. Each row is now a label and a value on one line, with an
  explanation ("Merged from ...", "Set by SPM_DNS_BLOCKLIST_MAX_DOMAINS.")
  on its own line under both.
- **The browser e2e suite waits for the geo-block import it starts.** The
  Geo-block test clicked "Download and block IPs" and moved on after 5
  seconds; the backend went on importing the CN networks (8.4 s on one CI
  run) and committed them during the next test, above the two addresses
  that test had just imported, so "fits a 390 px wide screen" did not find
  203.0.113.201 on the first page, on its retry either. The Geo-block test
  now waits for the answer (200, or 502 when the feed is unreachable), the
  phone test checks its import answered 200 and finds the address by
  search instead of by its place in the list.
- The WAF image stores its binary once, owned by root and run by the `waf`
  user, who can no longer change it. A `chown` after the copy wrote a second
  full copy of the binary in its own layer (8.1 MB on amd64) and let the
  process change the mode of its own executable. CI checks both.
- **Analytics counts the internal addresses of its own 7 days.** "Requests
  from N internal addresses are not counted" under the blocks-per-day chart
  counted every internal address ever logged, sinkhole (DNS) rows included,
  so it read 4 where the Clients page, over the same days, read 2.
  `GET /api/analytics/blocked-by-day` now returns in `internal_sources` the
  internal sources that sent client requests in the chart's 7 days (networks
  in GDPR mode), and the text says "in these 7 days". The Clients page no
  longer says its internal addresses are "not counted on the Overview", whose
  own figure covers 24 hours: they are not counted in any statistic.
- **Sizes keep one decimal below 100 of a unit.** The Access logs showed
  `3 KB` next to `6.9 KB` and `7 KB`, as if measured to two precisions. A
  size under 100 of its unit now always has one decimal (`3.0 KB`,
  `50.0 MB`); from 100 up it has none (`252 KB`), as before.
- **A small blocked share is drawn as a bar, not as a sliver.** The share
  bar of the Overview's Blocked card and of the Clients table filled its
  share of a rounded track: 2.2% of an 80 px track was 1.75 px, which the
  rounding clipped into something like a "(". The fill is now at least 2 px
  with a square start; a client with no blocked request shows a muted "0%"
  and no empty track, rather than "0.0%" over an empty bar on every row.

### Internal

- The `UI layout (Playwright)` check is required on `main`, in the ruleset and
  in `.github/branch-protection.json`, so a page that overflows, wraps or
  misaligns at desktop, 1250 px or phone width cannot merge.
- The Analytics layout test reads the four smaller cards once every section
  has loaded, in one pass: read one at a time, a chart loading above them
  could move the grid between two reads and fail the check on a correct page.

## [3.18.3] - 2026-10-28

A fix release. The web UI keeps working when the backend container is
recreated on its own. Only the web image changes behaviour; the other images
change only their version. Nothing is **BREAKING** and `X-API-Version`
stays 1.

### Fixed

- **The web UI keeps working when the backend container is recreated on
  its own.** nginx resolved the backend name once at start: a backend that
  came back on a new address (`docker compose up -d backend`, a rebuild of
  that service alone) left every `/api` request answering 502 until `web`
  was restarted. Seen on the standing test host after the v3.18.2 update:
  nginx kept 172.18.0.2, the backend was on 172.18.0.3. The backend name is
  now resolved again every 10 seconds through the container's resolver. A
  `BACKEND_URL` with an address, or with a name only `/etc/hosts` holds, is
  resolved once at start as before.

## [3.18.2] - 2026-10-28

A fix release. With SafeSearch or YouTube Restricted Mode on, Google, Bing,
DuckDuckGo and YouTube load again through the proxy. Only the dns image
changes behaviour; the other images change only their version. Nothing is
**BREAKING** and `X-API-Version` stays 1. `SAFESEARCH_REFRESH_SECONDS` is a
new optional setting (default 3600).

### Fixed

- **With SafeSearch or YouTube Restricted Mode on, Google, Bing, DuckDuckGo
  and YouTube load again.** Both features were `cname=` overrides to hosts
  dnsmasq does not know locally, and dnsmasq follows a CNAME only to a local
  name: it answered `www.google.com` with the CNAME and no address, so the
  proxy could not connect (`TCP_TUNNEL/503` in 1 ms) for as long as the
  feature was on. The enforcement hosts are now resolved through the
  upstream resolvers when dnsmasq starts and declared with `host-record`.
  If a lookup fails, Google and YouTube use 216.239.38.120, the address
  Google documents, and Bing and DuckDuckGo are blocked (0.0.0.0) rather
  than left unfiltered, with a warning in the dns log. The hosts are
  resolved again every hour (`SAFESEARCH_REFRESH_SECONDS`), so a blocked
  target recovers and a moved CDN address is followed; dnsmasq restarts
  only when an address in use changed.

### Internal

- **A release image whose signature Docker Hub lists a few seconds late
  passes the signing step.** The first v3.18.2 build signed the dns image
  on Docker Hub at 21:18:02Z (an OCI referrer), `cosign verify` ran at
  21:18:04Z and found none, and the build failed; a rerun did the same with
  3 s between the two. `scripts/cosign-sign.sh` now checks up to 6 times, 10 s apart,
  before it fails the step, and signs only once.

- **A release image is signed again after a transient failure, and the job
  checks the signature is there.** v3.18.1's Docker Hub copy of the backend
  image has no signature: Rekor recorded cosign's first upload, its
  response was lost, cosign's own retry got 409 "an equivalent entry
  already exists", and the signature was never attached. The GHCR images,
  which the installer and the compose files use, are signed.
  `scripts/cosign-sign.sh` runs cosign afresh up to three times (a new run
  uses a new key, so it cannot collide with the last attempt) and then runs
  `cosign verify` with the identity in SECURITY.md, so the step fails only
  when no valid signature is attached.

## [3.18.1] - 2026-10-28

A security fix release. A request body of 64 KiB or more crossing the WAF
no longer fails, and can no longer stop the proxy for every client
([GHSA-9x87-g42q-5w3f](https://github.com/fabriziosalmi/secure-proxy-manager/security/advisories/GHSA-9x87-g42q-5w3f)).
Only the WAF changes behaviour; the other images change only their
version. Nothing is **BREAKING** and `X-API-Version` stays 1.

Until you can upgrade, `icap_service_failure_limit -1` in
`config/custom_squid_extra.conf`, followed by a restart of the proxy
container, prevents the outage.

### Security

- **A request body of 64 KiB or more no longer fails, and can no longer
  stop the proxy for every client** (GHSA-9x87-g42q-5w3f). Squid offers the WAF a 204 ("no
  modification") only for a message it can keep a copy of; for a body of
  64 KiB or more it does not. The WAF answered 204 anyway, so Squid
  answered the client 500, and after eleven such requests suspended the
  ICAP service: with REQMOD fail-closed (the default) every request from
  every client got 500 for 180 seconds, repeatable by anyone who can use
  the proxy. The WAF now returns the message itself in a 200 when a 204 is
  not offered, with the whole body: it inspects at most the first 1 MiB,
  and before this it also forwarded only what it had read. Measured on
  Squid 7.7: before, 65,535 bytes passed and 65,536 got 500; after, bodies
  up to 2 MB pass and eleven 64 KiB uploads leave the service up. Until you
  upgrade, `icap_service_failure_limit -1` in
  `config/custom_squid_extra.conf` prevents the suspension. Inspecting a
  large body costs about 1 microsecond per byte (about 0.95 s for 1 MB),
  which these uploads now pay instead of failing.

### Internal

- E2E (production compose + smoke) is a required check on `main`, in the
  ruleset and in `.github/branch-protection.json`, so a change that breaks
  only the production compose can no longer merge.

## [3.18.0] - 2026-10-28

The WAF and the backend get their shared service token without any
configuration, the WAF's block alerts are retried, counted and delivered on
shutdown, a log rotation no longer drops lines, the web container stops
publishing `/api/internal/`, and the domain statistics show the status the
proxy enforces. Nothing is **BREAKING** and `X-API-Version` stays 1.

Three things change on upgrade. A boolean setting stored as anything other
than `"true"` or `"false"` (such as `"1"`) is now read as off everywhere,
including by the WAF reconciler, and the API refuses such a value with 400. A
`data/.enc_key` that is not 64 hex characters stops the backend instead of
being replaced. A deployment that keeps its own compose file, and leaves
`INTERNAL_ALERT_TOKEN` empty, needs the new `service-token` volume on the
backend (read-write) and the waf (read-only); with the variable set, nothing
changes.

### Changed

- **A boolean setting takes only `"true"` or `"false"`.** Every setting whose
  default is one of the two, and `wizard_completed`, now refuses any other
  value with 400 on `POST /api/settings` and `PUT /api/settings/{name}`, and a
  restore skips it with the reason. A value such as `"1"` used to be stored
  and read two ways: the WAF reconciler took it as on, the Settings page and
  every other reader as off, so a heuristic the page showed as off ran in the
  WAF. The reconciler now reads only `"true"` as on, like the others; a
  heuristic stored as `"1"` before this version is pushed to the WAF as off,
  which is what the page already showed.

- **`INTERNAL_ALERT_TOKEN` can be left empty.** The backend then generates the
  service token at first start into a new `service-token` volume, mounted
  read-write in the backend and read-only in the WAF and in no other service
  (`scripts/check-config-contract.sh` enforces this for both compose files),
  and the WAF reads it when it needs it. A manual install from `.env.example`
  used to start with the token empty: every WAF block alert was dropped and
  the WAF refused the backend's management calls, with only a warning. A
  value set in the environment still wins. A deployment that keeps its own
  compose file needs the volume on both services to use this.

### Fixed

- **A failed read of the dashboard's all-time counts is no longer served as
  zero for 25 seconds.** The query's error was discarded and the zeros it left
  were cached as the counts, so a busy database made the Overview show wrong
  totals to every tab. The previous counts are kept, the failure is logged,
  and the next request retries.
- **A damaged `data/.enc_key` stops the backend instead of being replaced.**
  A file that exists but is not 64 hex characters (a partial restore, a stray
  edit) was treated as missing: a new key was generated and written over it,
  destroying the only copy that could decrypt the stored alert credentials and
  the proxy password. The backend now exits with an error naming the file and
  what to do. A damaged `data/.jwt_secret`, which costs only the open
  sessions, is moved to `.jwt_secret.rejected-<time>` and replaced, with a log
  line.
- **The log tailers' read offset survives a power loss.** It was written with
  a plain write and rename and no fsync, so a crash could leave an empty
  `.pos` that reads back as 0 and re-ingests the whole access log as
  duplicate rows; anything left at the fixed temporary name also made every
  offset write fail. It is now written through the same fsync-and-rename path
  as the key files, and that path has tests of its own.

- **A log rotation no longer drops the lines the tailer had not read yet.**
  When Squid rotated `access.log` (daily, to `access.log.0`), the tailer saw
  a file shorter than its offset and started the new one from 0, so the unread
  end of the old file never reached `proxy_logs`: always the last moments
  before each rotation, and the whole backlog when the proxy logged faster
  than the 5,000 lines per 500 ms the tailer reads. It now reads the rest of
  `access.log.0` first, batch by batch, and keeps its offset to retry if that
  insert fails.

- **The web container no longer publishes `/api/internal/`.** nginx proxied
  every path under `/api/`, so `POST /api/internal/alert`, the WAF's
  service-to-service route, was reachable from anything that could reach the
  UI, guarded only by `INTERNAL_ALERT_TOKEN`. It now answers `404` there; the
  WAF keeps posting to `backend:5000` on the internal network.

- **A WAF alert the backend refuses or never answers is counted and, when it
  may succeed, retried.** It used to be one log line and no metric: with
  `INTERNAL_ALERT_TOKEN` set differently on the two services every block alert
  was lost while `waf_notify_dropped_total` stayed 0. Network errors and 5xx
  are now tried 3 times with a short backoff; every delivery that still fails
  is counted in `waf_notify_failed_total{reason}` (`network`, `rejected`,
  `server_error`, `no_credential`) and logged with its event ID.
- **The WAF delivers its queued alerts and flushes the traffic log on
  SIGTERM.** It had no signal handler, so every `docker compose` restart or
  upgrade lost up to 64 queued alerts and the unflushed tail of the traffic
  log. It now waits up to 5 seconds for the queue. ICAP transactions in flight
  at that moment are still cut, because the ICAP library has no graceful
  shutdown (#143).
- **The WAF's management port has timeouts.** `:8080` (health, metrics, the
  backend's management calls) ran with none, so idle connections could hold
  it; it now has read, write, header and idle timeouts.

- **The domain statistics show the status the proxy enforces, without loading
  the blocklist into memory.** `GET /api/domains/statistics` read every
  blocklist entry into a map every 30 seconds (measured 83.7 MiB for
  1,000,000 names, against the backend's 128 MB limit) and then compared it
  with the raw destination, a URL or `host:port`, which rarely matched: a
  blocked domain reached over CONNECT showed as Allowed unless a request to it
  had been blocked. Each of the 50 destinations is now looked up by its host,
  through the indexes, against the name the proxy enforces (exact name, the
  `*.` and `.` prefixes dropped, any case), and a name on the allowed list is
  not reported as blocked.
- **A response the WAF blocks now reaches the notifications and carries an
  event ID.** A blocked download (`application/x-msdownload`, a JAR, a
  shortcut) or a response leaking a private key or a token was answered with
  the 403 but with no `X-WAF-Event-Id` and no alert to the backend, so it sent
  no notification and could not be joined to its access log row. It now gets
  an event ID on the 403, a `RESPMOD BLOCKED` log line with the event ID, the
  client and the URL, and a `waf_block` notification with `source: RESPONSE`.
- **`waf_safe_cache_hits_total` and `waf_safe_cache_size` are exported.**
  The WAF's `/metrics` looked the two values up under keys the cache never
  returned, so neither line was ever written.

### Internal

- **CI starts the production compose.** A new job, E2E (production compose +
  smoke), builds the five images under the names
  `deploy/docker-compose.prod.yml` uses, tags them `:ci`, and runs the compose
  smoke through that file the way `deploy/install.sh` deploys it, with nothing
  pulled. Until now CI only validated the file (`docker compose config -q`)
  and ran the development compose, so a mistake only in the production file
  reached users untested. `tests/ci-e2e.sh` takes `E2E_PROD=1` and
  `SPM_IMAGE_TAG` for it.

- *Verify popular list URLs* checks every URL even when a host is slow. It ran
  under `set -e`, so the first curl timeout (exit 28) ended the step without
  checking the URLs after it, and the red job stopped merges that had nothing
  to do with the lists. `scripts/check-list-urls.sh` tries each URL up to three
  times (again only on no response, 429 or 5xx); a host that never answers is
  a warning, a status other than 200 is still a failure, and so is a run where
  no URL answered at all.

## [3.17.0] - 2026-10-28

Each access log row records the server address the proxy connected to, the
SQL the backend builds is a type a request value cannot reach, and the
third-party images the compose files pin move to tags that drop their fixable
findings. Nothing is **BREAKING** and `X-API-Version` stays 1.

On the first start the backend adds the nullable column `resolved_ip` to
`proxy_logs` (no index, no schema version change). Rows logged before the
upgrade read `null`. The CSV export gains `resolved_ip` as its last column.

### Added

- Each access log row records the server address the proxy connected to
  (`resolved_ip`, from the `%<a` field of the `spm` log format): in
  `GET /api/logs`, the live feed, a new last column of the CSV export, and
  the request details on the Logs page ("Server address"). It is `null` for a
  request that reached no server (a denied one) and for rows logged before.
  It is a server's address, so GDPR mode does not mask it. The column is
  added to `proxy_logs` without an index.

### Security

- **Grafana in the `observability` profile moves 13.2.4 to 13.3.0**, in both
  compose files. CVE-2026-116587 (go-jose v4.1.4, a denial of service when
  parsing JWKs with RSA keys) reached the Trivy database on 2026-10-28 and
  turned the compose-image scan red; 13.2.5 still carries it, 13.3.0 does not.
  The same move retires the grpc and kin-openapi findings of the Grafana
  binary, and Grafana's curl and brotli packages.

  The Trivy ignore file loses ten entries no pinned image needs any more: the
  seven Grafana 13.2.4 ones above, and three for tailscale v1.102.5 that have
  been dead since the pin moved to v1.104.1. An ignore nothing needs is one a
  regression could hide behind.

  Checked before the change: the compose Grafana service still refuses to start
  without `GRAFANA_ADMIN_PASSWORD`, reports 13.3.0 healthy, and provisions the
  Prometheus datasource read-only. The provisioning messages it logs are the
  same as on 13.2.4.
- **Prometheus moves v3.15.0 to v3.15.1 and tailscale v1.104.1 to v1.104.2**,
  each pinned by digest. Without the ignore file, Prometheus goes from four
  fixable HIGH/CRITICAL findings to none and tailscale from four to one
  (golang.org/x/net 0.59.0, no tag fixes it yet). The tailscale pin moves in
  `overlay/tailscale/Dockerfile` and the production compose together, as
  `scripts/check-image-pins.sh` requires. Prometheus v3.15.1 loads the same
  six alert rules as v3.15.0 with no error in its log.
- **The test and adversarial stacks serve their mocks from
  `nginx:1.31.8-alpine-slim`**, pinned by digest, instead of the unpinned
  `nginx:1.31.8-alpine`. The slim image ships neither curl nor brotli, so
  their two findings (curl 8.22.0-r0, brotli-libs 1.2.0-r1) and the two
  ignore entries for them are gone, the one expiring on 2026-11-15 among
  them. The mocks need no module the slim image lacks, and the health checks
  use busybox `wget`, which it has.

  The ignore file holds seven entries, all for Go modules or Alpine packages
  inside the Grafana 13.3.0 bundled plugins, k6 2.3.0 and tailscale
  v1.104.2, each the newest tag of its image.

### Internal

- SQL statement text is its own type, `database.SQLText` (#467). An untyped
  constant converts to it; a string variable does not compile, so a request
  value cannot reach the text of a query by mistake. `database.Placeholders`
  and `database.JoinSQL` are the only explicit conversions, and
  `TestNoValueCanReachSQLText` walks every Go file and fails on any other, or
  on a concatenation passed straight to `Query`, `QueryRow`, `Exec` or
  `Prepare`. The daily breakdown binds its day index instead of formatting it.
- slopless 1.18.1 runs in CI at error severity (#467). Every error it reported
  was checked and is a false positive; each of the 36 is marked in place with
  its reason, so a new one fails the job.

## [3.16.0] - 2026-10-28

Egress can follow the IP ranges a provider publishes, the dashboard session
moves to an HttpOnly cookie that no script in the page can read, and with
GDPR mode on client addresses are masked everywhere they leave the backend.
Two API changes are **BREAKING** under `X-API-Version: 1`: read the Upgrade
notes and Removed first.

### Upgrade notes

- **Take a backup first.** On the first start the backend runs schema
  versions 7 (creates `egress_providers` and `egress_provider_entries`) and 8
  (archives three retired settings into the Audit log and deletes them, see
  below), each once; `PRAGMA user_version` is 8 afterwards.
- **The dashboard signs in with an HttpOnly session cookie** (`spm_session`)
  instead of keeping the token in the browser's `localStorage`. Everyone
  signed in to the dashboard signs in once more after the upgrade; a token an
  earlier version left in `localStorage` is revoked and removed on the first
  load. API clients are unchanged: `POST /api/auth/login` without
  `X-SPM-Session: cookie` still returns `access_token` and `refresh_token`, and
  Basic and bearer authentication work as before. An external reverse proxy
  in front of the dashboard must pass the `Cookie` and `X-Requested-With`
  headers through (nginx and Caddy do by default).

- **The backend service joins the proxy group: `group_add: ["13"]`** in
  `docker-compose.yml` and `deploy/docker-compose.prod.yml`. A deployment that
  keeps its own compose file should add it to the backend service; without it
  the backend logs a warning on each proxy password change and new
  credentials get `407` until the proxy reloads, as before.

- **Schema version 8 archives and deletes `allowed_networks`, `waf_custom_rules`
  and `waf_block_threshold` from `settings`** (#444). If any of the three keys
  had a row in `settings`, the migration copies its previous value into the
  Audit log (`action = retire_setting_value`, `username = system`, `target` set
  to the key name, `details` holding `{"value": "..."}`, truncated at 64 KiB
  with `"truncated": true` when longer) before deleting the row. `retire_setting_value`
  rows follow the Audit log retention of 365 days (`AuditRetentionDays`), so
  values can be recovered from the Audit log for a year or from a database
  export at any time. `waf_custom_rules` in the database was never read by the
  WAF: active custom rules live in `/config/waf_custom_rules.txt`.

### Removed

- **BREAKING** (`X-API-Version: 1`): **the settings `allowed_networks`,
  `waf_custom_rules` and `waf_block_threshold`, which nothing in the backend,
  proxy or WAF read** (#444). Schema version 8 archives their values into
  `audit_log` (`retire_setting_value`) and deletes their rows; `POST
  /api/settings` skips them, `PUT /api/settings/{name}` answers 400, and
  `POST /api/maintenance/restore-config` lists them in `skipped_settings`.

### Added

- `scripts/local-ci.sh` runs the 26 required CI gates locally, including the
  Docker stack suites, Playwright and Trivy, and writes `results.txt` with
  one line per gate. It runs only in a linked git worktree, since the suites
  wipe `config/`, `data/` and `logs/` and rewrite `.env`
  (`SPM_LOCAL_CI_ALLOW_RESET=1` accepts a disposable clone), and holds a lock
  so two runs on one Docker host never collide; a lock left by a process that
  no longer runs is taken over. See `tests/README.md`.
- The global search (Cmd+K / Ctrl+K) also searches Allowed IPs, Allowed
  domains and the egress allowlist, and a result opens its own tab of
  Blacklists, or the Egress page, with the searched term in the filter. The
  "Domain blacklist" line of Analytics opens the Blocked domains tab.

- Managed egress destination provider lists (`GET /api/egress-providers`,
  `PUT /api/egress-providers/{name}`, `POST /api/egress-providers/url`,
  `DELETE /api/egress-providers/url/{id}`,
  `POST /api/egress-providers/{name}/refresh`,
  `POST /api/egress-providers/{name}/apply-held`) and the **Provider lists**
  section on the Egress allowlist page: operators can enable IPv4 and IPv6 CIDR
  ranges from a fixed 12-provider catalog (`amazon`, `cloudflare`,
  `digitalocean`, `facebook`, `github`, `google`, `linode`, `microsoft`,
  `oracle`, `telegram`, `twitter`, `vultr`, plus `all`) fetched at a pinned
  commit of `lord-alfred/ipranges`, or add custom CIDR list URLs.
  Shared-network providers require explicit confirmation (`confirm_shared:
  true`, with a confirmation dialog in the UI and a danger dialog showing the
  IPv4 space percentage for `all`). Updates are validated as a whole before
  replacing the previous list (rejecting malformed lines, prefixes wider than
  `/8` in IPv4 or `/16` in IPv6, any non-public range, or lists over 50,000
  entries), held for manual approval when covered addresses grow by more than
  25% or when a previously empty address family appears from zero while the
  other family already had entries, refreshed every
  `egress_provider_refresh_hours` hours (default 24, from 6 to 168, configurable
  under Settings, Filtering), recorded in the Audit log with commit SHA and
  counts, and exported into `dst_allow_ip.txt` as a deduplicated union without
  touching the manual egress allowlist.
- The `observability` profile starts: `infra/` holds the Prometheus
  configuration (scraping `backend:5000/metrics` and `waf:8080/metrics`), six
  alert rules in `infra/prometheus/rules/spm.rules.yml` and the Grafana
  Prometheus datasource. A CI job starts the profile and checks both.
- `GET /api/status` and `GET /api/security/cve` report `cves_checked`, false
  for a Squid major version the CVE list does not cover (the Squid 7 the image
  ships); the dashboard shows "Not checked for Squid 7.x" instead of a zero
  count.

### Changed

- **Dashboard sessions moved from `localStorage` to an HttpOnly cookie.**
  Script in the page, an injected one included, can no longer read the
  session token. The cookie is `SameSite=Strict`, `Path=/api`, `Secure` over
  https, and lasts `JWT_EXPIRE_DURATION`. A state-changing request
  authenticated by the cookie alone needs `X-Requested-With: spm` and a
  same-site `Origin`, or answers `403`. `GET /api/session` reports the session
  (`username`, `via`, `expires_at`), and logout and password changes clear or
  renew the cookie. CORS no longer names the dashboard's host over plain
  `http://`.

- The notification queue reads and decrypts the notification settings once
  for a burst of alerts instead of once per alert (measured: about 28 µs and
  119 allocations per read on an Apple M4, 31 ns for a cached one). A save
  through the API, a config restore or a database reset applies to the next
  alert; a change made outside the API reaches the queue within 2 seconds.

- The UI no longer shows the global "Failed to load data" toast on top of the
  error each page already reports in place. Signing in reads
  `GET /api/settings` once instead of twice, and the active Blacklists tab and
  the Egress page take the list count from the page they already download
  instead of a second `?limit=1` request. The sign-in screen, the setup wizard
  and the global search load as separate chunks: the entry chunk goes from
  76.3 kB to 35.7 kB (23.1 kB to 11.0 kB gzip). Unused CSS, components and the
  `zod` dependency are gone.
- The setup wizard writes only the settings it shows: it no longer sets
  `enable_proxy_auth`, `ssl_bump_enabled`, `enable_time_restrictions` and
  `enable_bandwidth_limits` to `false`.

- **BREAKING** (`X-API-Version: 1`): **with `gdpr_mode` on, client endpoints
  and log filters operate on `/24` (IPv4) and `/64` (IPv6) networks instead of
  single addresses** (#459). `GET /api/clients/statistics` and `top_clients` in
  `GET /api/dashboard/summary` aggregate rows by network (`ip_address` / `ip`
  masked as `192.168.1.x` or `2001:db8:1:2::x`, `network` CIDR, distinct
  `addresses` count, and `"mixed"` classification when a network mixes internal
  and external addresses); `GET /api/clients/{ip}/details` and the `source_ip`
  filter on `GET /api/logs` and `GET /api/logs/export` accept `/24` and `/64`
  CIDRs (both URL-encoded `%2F` and `/api/clients/{ip}/{prefix}/details`) and
  refuse single addresses with `400` while `gdpr_mode` is on; `GET
  /api/database/export` adds `"contains_unmasked_addresses": true` when
  `gdpr_mode` is on.
- The sign-in page, the setup wizard and the device setup panel use the design
  system the other pages use (tokens, shared buttons and notices, both
  themes); a test fails if a legacy colour or shadcn class returns under
  `ui/src`. The unused `IpBadge` and `Card` components are removed.
- `WAF_FAIL_OPEN` reaches the WAF as well as the proxy in both compose files,
  as their comment said; the config contract check fails if a shared variable
  is missing from either service.
- A new install stores a 2000 MB disk cache, the size Squid already used until
  the first save; an install that saved 1000 keeps 1000.

### Fixed

- Signing out with unsaved Settings changes asks first ("Sign out and lose 3
  unsaved changes?", naming the sections); before, the changes were dropped
  without a word.
- A database reset now clears the cached `gdpr_mode`, which kept its old
  value for up to 30 seconds after the reset emptied the settings.

- Proxy login: a changed proxy password works at once. The backend writes
  `proxy_users.htpasswd` with the proxy group (gid 13) itself, also on the
  file's first write, as a member of that group through `group_add` and with
  no capabilities added. Before, the file kept the backend's group until the
  proxy's generator reset it on the next reload, and Squid answered `407` to
  the new credentials in between. `scripts/check-config-contract.sh` fails if
  a compose file loses `group_add`, and the ACL matrix fails if the proxy
  image's `proxy` user moves off gid 13.

- Accessibility: the password reveal button sits inside the field and keeps
  one name ("Show password") with a pressed state; the expanded Search button's
  name matches its visible text; the sidebar is an `aside` landmark; the global
  search is a combobox with a listbox, `aria-activedescendant` and a spoken
  result count; tables keep a keyboard-focusable scroll box without repeating
  the name of the section around them as a second region.
- A settings refetch that fails after the first load (after a save, say) no
  longer replaces the whole UI with the "backend did not answer" screen and
  its unsaved drafts; a sign-in screen or wizard chunk that fails to load
  shows an error instead of a blank page.

- With `gdpr_mode` on, `GET /api/dashboard/summary` (`last_24h_clients` and
  `last_24h_internal_sources`) counts distinct `/24` and `/64` networks via
  `privacy.NetworkPrefix` instead of distinct unmasked IP addresses, as
  `GET /api/clients/statistics` already does (#459); `Clients`
  labels the search box (`Filter clients by network or IP address`) and lifetime
  detail note (`for this network`) for network rows, and `Logs` converts masked
  `192.168.1.x` and `2001:db8:1:2::x` addresses to `/24` and `/64` CIDRs (`Show
  this network's requests`) instead of hiding the filter action.
- `POST /api/maintenance/restore-config` no longer adds `restored_egress_providers`
  into `restored_entries`; `Maintenance` states in the Backup description that
  enabled egress providers and custom URLs are backed up without their downloaded
  entries, lists egress providers in the pre-restore confirmation and post-restore
  result (`8 list entries and 1 egress provider`), notes when provider lists are
  downloading in the background (`egress_providers_refreshing`), and invalidates
  the query cache after a restore; `egress_provider_refresh_hours` uses its own
  `provider_cycle` apply mode (`StartEgressProviderRefresh` sleeps for the full
  interval even when `egress_default_deny` is off), and `ChangePassword` uses
  sentence case on its field labels and submit button.
- First-run sign-in, setup wizard and client setup report what actually
  happened: `Login` distinguishes 401 (`Invalid username or password`), 429
  rate-limit responses (showing the backend's `detail`), 5xx or unreachable
  backend errors, and missing tokens, and adds a password reveal toggle (also
  added to Confirm New Password in Settings); `App` shows a retry notice instead
  of skipping the setup wizard when `GET /api/settings` fails on initial load;
  `SetupWizard` removes the misleading devices step, describes every setup and
  strictness option by the exact settings it enables without turning on
  bandwidth limits or `aggressive_caching_enabled`, invalidates the settings
  query cache after saving, and reports the real `applyToProxy()` outcome
  (`applied`, `pending`, `refused`, `failed`) referencing `Settings, Admin and
  backup, Reload the proxy`; `POST /api/maintenance/reload-config` answers 500
  (`code: trigger_write_failed`) instead of 200 `success` when `.reload-squid`
  cannot be written; `ClientSetup` awaits `navigator.clipboard.writeText` before
  reporting a copy, shows `Authentication: Username and password` on iOS when
  `enable_proxy_auth` is on, and removes the duplicate `Connect Your Devices`
  heading.
- `gdpr_mode` (Settings > Logs and privacy > Mask client IPs) masks client
  addresses everywhere they leave the backend: `GET /api/clients/statistics`,
  `GET /api/clients/{ip}/details`, `GET /api/dashboard/summary` (`top_clients`
  and `recent_blocks`), `GET /api/logs`, `GET /api/logs/export`, `/api/ws/logs`,
  the MCP server and outbound WAF alert notifications (formatted messages, raw
  webhooks and digests), instead of leaving full addresses in client statistics,
  the dashboard and alerts; IPv6 addresses are masked to their `/64` prefix
  (`2001:db8:1:2::x`) instead of only the last 16-bit group (#459).
- Squid serves distinct branded error pages for DNS lookup failures
  (`ERR_DNS_FAIL`), refused or unreachable destinations (`ERR_CONNECT_FAIL`),
  interrupted reads (`ERR_READ_ERROR`), socket creation failures
  (`ERR_SOCKET_FAILURE`), unreachable ICAP security inspection when
  `WAF_FAIL_OPEN=0` (`ERR_ICAP_FAILURE`), and every other Squid 7 error
  template, instead of showing "Access Denied" for network errors or stock
  Squid pages with `ERROR: loading file` lines in `cache.log`; the Access
  Denied page shows the client IP address instead of `"-"` (#443).
- `POST /api/database/reset` clears the tables in one transaction and answers
  500 naming the table that failed, instead of reporting success after errors;
  its own audit row is written after the wipe, so it is the first row of the
  new log.
- `GET /api/docs` is listed as requiring authentication, as it does.
- The installer's port check and its hint read `compose.prod.yml`, the file
  the production stack runs.

## [3.15.0] - 2026-10-25

The interface is rebuilt page by page on what the backend measures, every
request records the rule that blocked it, and the proxy no longer loads a
list the backend has not vouched for. `X-API-Version` stays 1; the changes to
the HTTP surface are marked **BREAKING** under Removed and Changed. Read
**Action worth knowing about on upgrade** first: four schema steps run once on
the first start and cannot be undone, and a blocklist that fails verification
at boot stops all traffic until a verified copy arrives.

### Security

- **Turning on the proxy login makes the proxy ask for credentials**
  (GHSA-g9jf-vq92-4vpp, medium). The configuration generator inserted the
  login rule only when `/config/proxy_users.htpasswd` existed, and created
  that file only from `BASIC_AUTH_USERNAME` and `BASIC_AUTH_PASSWORD`, which no
  shipped compose file passes to the proxy. With "Require proxy login" on, the
  generator logged that authentication was enabled and wrote a configuration
  without the rule, so every client on an allowed network kept using the proxy
  without logging in (from 3.4.1). The proxy login now has its own credentials,
  set in Settings, Clients and access, Login: `proxy_auth_username` and the
  write-only secret `proxy_auth_password`. The backend writes the password
  file itself, as bcrypt, and asks the proxy to reload; the proxy container
  never receives the dashboard's admin password. With the login on and no
  usable password file, the proxy refuses every client on the allowed networks
  with 403 and the block reason `proxy_auth_unset`, and the dashboard says so
  on the Overview and in the section. `/api/status` reports `proxy_auth` and
  `/api/analytics/coverage` `proxy_login_status`. After a change of
  credentials, Squid reads the new file within about 2 seconds; a client
  without cached credentials gets 407 in that window. The password file holds
  bcrypt hashes only and is readable, inside the stack, by the services that
  mount `config/`.
- The `web` image ships curl and libcurl 8.23.0-r0, fixing CVE-2026-92392
  (HTTP/2 upload use-after-free, HIGH), on a base image that still carries
  8.22.0-r0 (#452).

### Action worth knowing about on upgrade

- **An install that turned on the proxy login before 3.15.0 refuses every
  client until proxy credentials are set** (GHSA-g9jf-vq92-4vpp). The login
  was never enforced; after the upgrade it is, and without credentials the
  proxy fails closed. Set them in Settings, Clients and access, Login, then
  configure the devices with them. An install that passed `BASIC_AUTH_*` to
  the proxy by hand keeps its password file and keeps working.
- **Take a backup first; the migrations are not reversible.** On the first
  start the backend runs schema versions 3 to 6, each once, in one transaction
  that also records the version (`PRAGMA user_version` 6 afterwards, logged as
  `schema migrated` with the version). Rolling back to 3.14.x means restoring
  the backup taken before the upgrade. The steps:
  - **3** counts as blocked the requests the DNS sinkhole stopped before block
    reasons were recorded (#424): a row whose reason is `unclassified`, whose
    status ends in `/503`, that is a client request and not a DNS resolver
    row, whose host is a domain blacklist entry (`name` or `*.name`, in lower
    case) not excluded by the domain whitelist, and that was logged at or
    after the entry was added, becomes `blocked = 1` with the reason
    `domain_blacklist_dns_reconstructed` ("Domain blacklist (DNS),
    reconstructed"). Nothing else is reinterpreted. On 1,000,000 log rows and
    640,000 blacklisted domains the step took 27 to 31 s at the compose limits
    (measured for #424), so the first start takes that much longer.
  - **4** creates `list_sources` and gives the four IP and domain lists a
    `source_id` (#426). Entries from before the upgrade show "Source not
    recorded".
  - **5** rewrites egress allowlist entries stored as `*.name` to `.name`,
    which is what Squid can match; an entry whose `.name` form is already
    listed, and a bare `*.`, are removed instead. One audit row by `system`
    (`rewrite_egress_wildcards`) names them (#431).
  - **6** deletes the rows of the retired settings listed under Removed
    (#432).

  The log table also gains a `block_reason` column (existing rows read
  `unclassified` and keep their blocked flag) and the partial index
  `idx_proxy_logs_blocked_reason` (#419, #429).
- **A blocklist that fails manifest verification at boot denies every
  client** (#445). The proxy now copies the exported lists at boot through
  the watchdog's verified copy. If the IP or domain blacklist does not match
  `/config/lists.manifest.json`, or the manifest cannot be read, Squid has no
  copy to fall back to and every client request is denied (logged as
  `lists_unverified`, #446) until the watchdog copies a verified list; an
  allowlist without a verified copy starts empty. A backend that writes no
  manifest at all is still accepted, with a warning. Upgrade the backend and
  the proxy together.
- **Installs that set `WAF_H_*` in `.env` and never saved the heuristics in
  Settings** now have the compose defaults stored (all heuristics on except
  sequence validation), and the WAF reconciler pushes them to the WAF (#432).
  Set the heuristics under Settings, Inspection to keep values of your own.
- **`GET /api/logs`, its CSV export and the MCP tool `spm_recent_logs` leave
  the stack's own traffic out by default** (#429). Pass
  `include_internal=true` for the previous result. A `source_ip` that names an
  internal address is still answered.
- API callers that read notification secrets back from `GET /api/settings`
  now get no value (#425), and callers that write a retired setting with
  `PUT /api/settings/{name}` get 400 (#432). Tailscale is configured with
  `TS_AUTHKEY` in `.env`, as before.

### Removed

- **BREAKING** (`X-API-Version: 1`): `GET /api/security/score` answers
  `410 Gone` (#432). The score counted four settings that nothing enforced:
  `enable_ip_blacklist`, `enable_domain_blacklist`, `block_direct_ip` and
  `enable_waf`. Squid always denies the IP and domain blacklists and direct-IP
  URLs, and the WAF is always on the ICAP path, so a working install scored
  low and flipping a switch raised the score without changing anything. The
  MCP tool `spm_security_score` is removed with it.
- **BREAKING** (`X-API-Version: 1`): **the settings `enable_ip_blacklist`,
  `enable_domain_blacklist`, `enable_waf` and `block_direct_ip`, which nothing
  enforced, and `tailscale_enabled`, `tailscale_auth_key`,
  `tailscale_hostname`, `ddns_enabled`, `ddns_provider`, `ddns_domain`,
  `ddns_token` and `auth_method`, which nothing read** (#432). The Tailscale
  and DDNS tokens were stored in clear. Schema version 6 deletes their rows.
  `POST /api/settings` skips them as it skips the other keys it does not write
  (the rest of the request is saved), `PUT /api/settings/{name}` answers 400
  for them, and a restore lists them as not restored.
- The UI no longer depends on recharts (#430), and the README's four unused
  screenshots and `examples/test_import.sh`, which called retired endpoints,
  are gone (#437, #438).

### Added

- **Every request records the rule that decided it** (#419). Each Squid deny
  rule sets a reason that the access log carries, and a WAF block is marked
  by the WAF's own ICAP reply, which an upstream server cannot forge. Log
  rows carry `block_reason`; `blocked` is derived from it, so an origin
  server's own 403 is no longer counted as a block. The log statistics, the
  dashboard summary and the client detail report `blocked_by_reason`, and the
  Analytics breakdown groups by reason instead of guessing from the status
  code. The vocabulary is in `docs/design/block-reasons.md`. A request the
  fail-closed lists gate denies has its own reason, `lists_unverified`
  ("Lists not verified"), instead of `other` (#446).
- **Notification limits** (#439). Every WAF block and every failed sign-in
  used to become one alert to every channel, braked only by queue overflow,
  which drops at random: a scanner blocked 1,000 times sent 1,000 Telegram
  messages. The backend's notification queue now groups alerts by event type
  and client address: the first is sent at once, the rest within
  `notify_group_window_minutes` (default 10, 1 to 1440) are counted (WAF
  blocks by category) and one digest follows when the window ends
  (`event_type` `waf_block_digest` or `login_failure_digest`, with `count`,
  `window_minutes` and, for blocks, `category_counts`). Each channel sends at
  most `notify_max_per_hour` deliveries in any rolling hour (default 20,
  1 to 1000), digests included; past it the channel holds the rest and sends
  one `alerts_held_back` notice with the count once a slot of the hour frees.
  `notify_waf_block`, `notify_login_failure` and `notify_min_level`
  (`info`, `warning`, `error`) switch event types and low levels off. All
  five are seeded, validated by the backend and set under Settings, Alerts.
  The test alert is outside the limits. At most 10,000 addresses are grouped
  at a time. The counts are in memory: a graceful shutdown sends the pending
  digests and notices, a crash loses them.
  `spm_notifications_held_total{reason, channel}` counts what was held:
  `reason="cap"` on the channel that held it, `reason="grouped"` with
  `channel="all"`. The WAF is unchanged.
- **Where list entries came from** (#426). Every import, URL refresh,
  Popular list, manual add, geo-block, paste and restore records its source.
  `GET /api/{ip,domain}-{blacklist,whitelist}/sources` lists them,
  `DELETE .../sources/{id}` removes one source's entries and re-exports the
  lists, and `GET .../export` downloads a whole list.
  `GET /api/blacklists/enforcement` reports what enforces each list: the
  domain limit, what the allowed list removes, and the proxy's records of
  what Squid loaded (`domain_acl_status.json`, and the new
  `ip_blacklist_acl_status.json`).
- `POST /api/ip-whitelist/import` and `POST /api/domain-whitelist/import`
  check each pasted line as the single add does, in one transaction under one
  "Pasted list" source, and report added, skipped and refused with reasons
  (#436).
- `GET /api/logs` filters on the server (`source_ip`, `outcome`, `reason`,
  `q`, `include_internal`, `before_id`, `sort=id`); a malformed value answers
  400, `meta.total` counts the filtered rows and `meta.internal` the internal
  rows left out. Rows, live ones included, carry `reason_label`, `internal`
  and `kind`. `GET /api/logs/export` streams the same filters as CSV, with
  cells starting `=`, `+`, `-` or `@` written as text (#429).
- `GET /api/audit-logs?category=changes|signins` filters on the server and
  reports `meta.retention_days` (#431).
- `GET /api/analytics/blocked-by-day?tz=<IANA zone>` (calendar days in the
  viewer's zone, stacked by reason) and `GET /api/analytics/coverage` (what
  protection is in force, from the WAF and the proxy's own records) (#428).
- **The stack's own addresses are told apart from clients** (#422). An
  address is internal when it is loopback, one of the backend's own, or in a
  subnet of the backend's interfaces into which the proxy resolves; no range
  is hard-coded, so a LAN device in 172.16.0.0/12 stays a client.
  `/api/clients/statistics` rows carry `internal` and `kind` and
  `meta.internal` counts them; the summary gains `last_24h_internal_sources`
  and `last_24h_internal_requests`.
- The dashboard summary reports the last 24 hours (`last_24h_requests`,
  `last_24h_blocked`, `last_24h_clients`, `blocked_by_reason_24h`) and
  whether Squid holds its own copy of the domain blacklist
  (`squid_domain_acl`) (#421).
- `GET /api/waf/heuristics`: which heuristics the running WAF applies, or why
  the WAF could not be asked (#432).
- `POST /api/notifications/test` reports each channel's delivery
  (`data.channels`: channel, delivered, HTTP status, reason) and whether
  alerts are switched on (`data.notifications_enabled`). It tests every
  channel that has all of its settings stored, also while alerts are off
  (#432).
- `webhook_bearer_token`: an optional secret sent as
  `Authorization: Bearer <token>` with every webhook delivery, stored
  encrypted and never returned, like the other channel secrets (#432).
- `POST /api/settings` answers a refused request with every refused value in
  `errors` (`{key: message}`); `detail` still names the first. A save that
  carries WAF heuristics reports what the WAF did with each in `data.waf`
  (#432).
- The gauge `spm_db_integrity_ok`, a `startup step` log line with the duration
  of each start-up step, and `scripts/measure-backend-startup.sh`, which
  repeats the start-up measurement under the compose limits (#441).

### Changed

- **BREAKING** (`X-API-Version: 1`): **notification secrets are write-only**
  (#425). `GET /api/settings` returns no value for the nine channel secrets
  (`webhook_url`, `webhook_bearer_token`, `gotify_url`, `gotify_token`,
  `teams_webhook_url`, `telegram_bot_token`, `telegram_chat_id`, `ntfy_url`,
  `ntfy_topic`); each row carries `secret`, `is_set` and, when the stored
  value cannot be decrypted, `decrypt_failed`. `POST /api/settings` keeps a
  stored secret that arrives empty; `?clear=<key>` removes one. Before, a
  secret the backend could not decrypt came back empty and the next Save
  wiped it. `PUT /api/settings/{name}` with an empty value still clears it.
- **BREAKING** (`X-API-Version: 1`): **`GET /api/cache/statistics` reports
  what Squid measured** (#423). The statistics were never collected: the
  watchdog called `squidclient`, which is not in the image. The watchdog now
  reads Squid's cache manager on localhost once a minute (kept out of the
  access log and the WAF) and writes `/config/cache_stats.json`. The answer
  carries `state` (`current`, `stale` after three missed collections,
  `not_collected`, `unreadable`), `collected_at`, `age_s`, `interval_s`,
  `stale_after_s` and Squid's values, each `null` when Squid did not print it
  (the hit ratios for Squid's first minute). The previous fields stay for
  this release as deprecated aliases, but carry `null` where they carried 0:
  `hit_rate` and `byte_hit_rate` are the 5-minute ratios, `cache_size` and
  `max_cache_size` the disk figures as text, `objects_cached` the store
  entries, `simulated` is true whenever the values are not current, and
  `hits`, `misses` and `requests`, which were never measured, are always
  `null`. Each collection is one request Squid counts, as a miss.
- **BREAKING** (`X-API-Version: 1`), changed default: `GET /api/logs`, its
  CSV export and `spm_recent_logs` leave internal sources out unless
  `include_internal=true` (#429). See the upgrade notes.
- **BREAKING** (`X-API-Version: 1`): **Clear cache empties the disk cache and
  says what happened** (#435). `squid -k purge` is not a Squid command: it
  exited 1, the watchdog restarted Squid and every object on disk survived,
  while the API answered success as soon as it wrote the trigger. The
  watchdog now stops Squid, empties the `cache_dir` (only a disk cache under
  `/var/spool/squid`; anything else is refused before Squid is stopped),
  recreates it and always starts Squid again. `POST
  /api/maintenance/clear-cache` waits up to 45 s for the watchdog and answers
  200 `success` with `data.objects_removed`, 500 `clear_cache_failed` with
  `detail` and `data.step`, or 200 `pending` when the proxy did not answer in
  time; a trigger that cannot be written is a 500.
- **The interface is rebuilt on what the backend measures** (#415 to #422,
  #425, #428, #429, #431, #432, #437). Pages show "Not collected", "Not
  reported" or "Not available" instead of a zero nothing measured, counts use
  one format whatever the browser locale, and timestamps stored in UTC are
  shown in the viewer's zone.
  - New design tokens with contrast checked in both themes, shared
    components tested with axe-core, and a grouped sidebar (Overview,
    Traffic, Protection, System) that collapses to icons and becomes a drawer
    on narrow screens. Threat Intel becomes Analytics at `/analytics`;
    `/threats` redirects there.
  - Overview: the last 24 hours from the API, requests per hour, blocks by
    rule, the most blocked destinations and the latest blocks with their real
    reason, and only the notices the state calls for.
  - Clients: devices only, with the selected client detailed beside the
    table and a link to its requests.
  - Access logs: server-side filters, the stack's own traffic hidden unless
    asked for, CSV export, and "Allow this domain" on a reconstructed DNS
    block.
  - Analytics: blocks per day by rule, protection coverage in place of the
    score, and statistics that say what they count.
  - Blacklists: the source of every entry, what enforces each list, and
    Block DoH and the essential whitelist as tabs.
  - Egress allowlist and Audit log: what the list does right now, and every
    audit event written as a sentence.
  - Settings: one URL per section (`/settings/:section`, nine sections, the
    last one Appearance for the theme), one draft per section, a save that
    reports whether the proxy applied it, write-only secret fields, HTTPS
    inspection install steps per platform, and each action's result under
    its button. The sidebar shows the product's logo and a health line that
    names what is not running.
  - The README shows the current Overview and links a 30-second tour on the
    documentation site, regenerated by `scripts/demo/media.sh` from synthetic
    traffic.
- **Statistics count client requests.** Rows the DNS resolver logs for the
  proxy stay in the log but leave every count, a name looked up for A and
  AAAA is stored once (#419), and the stack's own addresses leave the
  Overview's counts, top lists and timeline (#422). `recent_blocks` covers
  the same 24 hours as the counts, and the all-time and today counts come
  from one snapshot, so today can no longer exceed all time (#421). The top
  destinations count `host:443` and `host` as one (#415). Shadow IT, service
  types and file types count clients only and read every host; service type
  matches the host, not the path, and file type reads the URL path instead
  of taking the top-level domain for an extension (#428).
- **A client asking for a sinkholed name gets the block page** (#419). Squid
  denies a destination that resolved to `0.0.0.0` or `::`, where the client
  used to see a connection error and the row counted as not blocked.
- The Squid access log line gains two fields at the end: the block reason
  and the WAF's `X-SPM-Reason` (#419). Anything parsing `access.log` must
  allow for them.
- The backend's proxy health probe opens and closes a connection instead of
  sending `GET` to Squid, and Squid logs only transactions that carry a
  request: the access log no longer gains a `NONE_NONE/400` row every 30
  seconds per open tab. `proxy_status` now means the port accepts
  connections (#429).
- **Every change to the blocked, allowed and egress lists writes an audit
  row** with its counts: single add and remove, bulk remove, clear-all, URL
  and Popular list import, pasted text, geo-block, source removal, restore,
  and one row per auto-refresh run by `system` (#431). Before, clearing
  640,929 domains left no row. A list URL is recorded without its user,
  password and credential-named query values. Removing an entry writes
  `remove_<list>` with the entry as target; rows written before as
  `delete_ip` or `delete_domain` with `id=N` are still read by the Audit page.
- A successful sign-in and a sign-out record the client address as the audit
  row's target, as a failed sign-in already did; the Audit page shows "From
  <address>", and "Address not recorded" for older rows (#433).
- `POST /api/egress-allowlist` and restore refuse `*.name`, which Squid
  matches against nothing, and name the `.name` form (#431).
- Notifications are no longer delivered to loopback, link-local, multicast
  or unspecified addresses, or into the networks the backend is attached to
  (the WAF, the proxy and the other containers of the stack). LAN, Tailscale
  and public addresses are delivered to as before. Redirects are not followed
  (#432).
- New validation in `POST /api/settings`: `cache_size` (1 to 9999999 MB) and
  `memory_cache` (1 to 999999 MB), the limits the proxy's generator reads;
  `auto_refresh_hours` (1 to 168); `blocked_file_types` (letters and digits);
  `cache_bypass_domains` (domain names); notification URLs (http or https, no
  credentials, not this host); the allowed-hours window must end after it
  starts; content filtering needs at least one extension (#432).
- Where no value is stored, the backend stores the defaults the services
  apply: the WAF heuristics as the shipped compose starts the WAF, the
  bandwidth and time values it writes when nothing is stored, and a blocked
  extension list (`exe,bat,cmd,dll,msi,scr,ps1,vbs`) so content filtering that
  is on blocks something. At startup the backend rewrites the blocked
  extensions and cache bypass files from the stored settings when they
  differ, and asks the proxy to reload. The setup wizard writes only settings
  something enforces, and no profile blocks `.js` (#432).
- **The backend checks the database in two stages** (#441). Before serving it
  runs `PRAGMA quick_check` (every page and constraint; a damaged page still
  stops the start), and 30 seconds after start it runs the full `PRAGMA
  integrity_check`, which also compares every index with its table, on a
  read-only connection of its own. A failure of the full check is logged as
  an error, sets `spm_db_integrity_ok` to 0 and makes `/readyz` answer 503,
  so the container reports unhealthy. Each SQLite connection's page cache is
  8 MB instead of 50 MB. On 1,000,000 log rows the start to the HTTP server
  went from 75 to 100 s to 13 to 19 s at the compose limit of 0.25 CPU.
- **Slow reconfigures are retried, not taken as applied** (#445). `squid -k
  parse` and `squid -k reconfigure` may take 40 s (they had 15 s and 10 s;
  Squid needs about 17 s to load 1,000,000 names at the compose limits). A
  reconfigure that times out stays pending and is retried on the next poll,
  and the reload trigger is not consumed.
- Squid is stopped with SIGINT: with SIGTERM it waited 30 s, past
  supervisord's 10 s, and every stop ended in SIGKILL. `docker stop` now
  closes requests in progress at once (#435).
- With GDPR mode on, the live log feed (`/api/ws/logs`) masks client
  addresses as `GET /api/logs` does; it carried the full address (#432).
- API messages, the WAF block alert, the proxy's log lines and the Squid
  error page title no longer contain em dashes (#445, #447).
- The documentation was checked claim by claim against the code and
  rewritten where it differed, with re-measured benchmarks (#438).

### Fixed

- **`/api/status` counts today's requests in the zone the logs are stored
  in.** It compared the UTC timestamps with the server's local date, so on a
  server east of UTC `requests_count` read 0 from local midnight to UTC
  midnight.
- **The content filter blocks `.EXE`, `.Exe` and a blocked extension
  followed by a query string** (#434). The ACL had no `-i`, and Squid matches
  the path with its query, so `/X.EXE` and `/x.exe?dl=1` passed. The pattern
  is now `\.exe(\?.*)?$`, matched without case; `/x.exe.txt?y=1` and
  `/get?f=a.exe&b=2` still pass. A file written by an older release is
  upgraded on the first start.
- **An allowed domain takes a blocked entry out however it is written**
  (#436). The exclusion compared stored strings, so an allowed `dot.example`
  did not remove a blocked `.dot.example`, `*.dot.example` or `Dot.Example`,
  which Squid and dnsmasq enforce as that name. One rule (lower case, no
  `*.` or leading dot) now drives the exclusion, the DNS hosts file and the
  counts.
- **A blocked domain written as `.name` is sinkholed**: dnsmasq did not
  answer for a hosts line `0.0.0.0 .name`; the hosts file now carries the
  name. `*.example.com` and `.example.com` each block `example.com` itself
  (#436).
- **Adding or removing an allowed IP or domain takes effect at once**: it did
  not export the lists, so it waited for the next blacklist change. Export
  downloads the whole list, not the 50 rows on screen (#426).
- **`PUT /api/settings/{name}` applies the setting as `POST /api/settings`
  does** (#442): it writes the marker file, list file or env file the proxy
  reads and pushes WAF heuristics to the running WAF. It wrote the database
  row only, so a toggle set this way (for example `egress_default_deny`)
  answered success and was not applied. A refused value still answers 400,
  and a secret named with an empty value is still cleared. The answer now
  carries `data`, and `status: "partial"` with `data.failed` when a proxy
  file could not be written.
- **The backend starts on a large database without being killed** (#441). On
  1,000,000 log rows and 640,000 blacklisted domains it was killed by the
  out-of-memory killer during start-up when the host had no swap, and
  restarted into the same loop: one 50 MB page cache costs about 110 MiB in
  this SQLite build, and the blacklist export held the 640,000 names in
  memory on top of it. Start-up now peaks at 31 MiB of anonymous memory. The
  export writes rows as it reads them, and a read error part way through
  fails the export instead of publishing a short list.
- **The proxy's configuration generator runs no Squid command** (#445).
  Three comments in its heredoc held commands in backticks, which the shell
  ran on every generation: three "FATAL: Unable to open configuration file"
  lines at boot, and on a running proxy a log rotation, a reconfigure on the
  old file and a second Squid on every regeneration. With 640,000 names the
  generator took 74 to 154 s; it now takes under a second.
- **The boot copy of the lists is verified against the backend's manifest**
  (#445). It was a plain `cp`, so a truncated export became the live list at
  boot, and every regeneration replaced the verified copy the watchdog had
  loaded. See the upgrade notes for the fail-closed gate.
- **The live log feed connects in a browser** (#418): the server selects the
  `spm.v1` subprotocol the UI offers, without which every browser failed the
  handshake.
- Restore writes the proxy's files as a Save does and reports the settings it
  applied and skipped, with reasons; it wrote the database only. Backup
  Config downloads the envelope Restore reads, not the database export
  (#425).
- `POST /api/settings` refuses a secret it cannot encrypt; it stored it in
  clear (#432).
- The Clients page and the Settings clients tile were always empty, the
  Blacklists tab counts read a deprecated field and showed 0, and charts
  drew three hourly points as a smooth curve (#415).
- The client detail drawer and the confirmation dialogs cover the whole
  window with an opaque panel, whatever page opens them (#416, #417).
- Global search sends `q` and `limit`, which the backend reads; it sent
  `search` and `page_size`, which were ignored (#429).
- An empty week in the analytics returns `[]` instead of `null` (#428).
- The documentation site builds again: the tour page wrote its asset paths
  with the site base already in them (#440).

### Internal

- `scripts/check-no-dashes.sh` gates `ui/src`, `docs/`, every Markdown file,
  the Squid error pages, `ui/index.html`, `ui/public` and `.env.example`
  (#415, #445, #447). A Go test in each module scans every non-test Go file
  token by token and fails on an em or en dash in a string literal (#448).
- The documentation workflow builds the site on pull requests that touch it
  (#440), and the web TLS check waits for the container's log line instead of
  reading the log once (#427).

## [3.14.3] - 2026-10-25

Fixes three defects found on a test deployment right after 3.14.2, two of
which stop the proxy. Nothing is required on upgrade and `X-API-Version` stays
1.

### Fixed

- **The proxy starts with any IP blacklist.** Squid warns once for every list
  entry another entry already covers (a single address inside a listed /24, for
  example) and aborts at startup once more than 1000 messages are queued before
  its log is open. A 50,772-entry import with 5,368 covered entries kept the
  proxy in a restart loop while the backend reported healthy; 3.14.1 fails the
  same way on the same data. The IP blacklist, the IP whitelist and the egress
  IP allowlist now reach Squid collapsed to the smallest set of networks that
  covers the same addresses, at boot and after every change. Lines that are not
  an address or a CIDR are dropped and counted in the proxy log.
- **Squid's own domain deny matches entries listed as `*.name`.** The backend
  stores wildcard entries in that form, which Squid read as a literal host name
  that never matches, so the deny added in 3.14.2 did nothing for them. Squid
  now holds the exact name, which is the name the DNS sinkhole blocks, and
  applies `SPM_SQUID_DOMAIN_ACL_MAX` to the names after removing duplicates.
- **HTTPS filtering (SSL-bump) no longer stops the proxy.** The certificate
  database was never created: the setup ran `security_file_certgen -c` on a
  directory it had just made, which the tool refuses ("Cannot create
  /config/ssl_db"), while the log said "initialized". With SSL-bump enabled,
  Squid then stopped ("sslcrtd_program helpers are crashing too rapidly"). The
  defect dates back to at least 3.10.3. The database is now created on the next
  start, and an existing one is kept.
- A default install no longer logs "ignoring EXTRA_SSL_PORTS" on every start:
  the empty default value was refused by the settings parser added in 3.14.2.
- The restore drill (`tests/shell/restore_test.sh`) no longer runs the host's
  real `docker compose`: it uses a stub and checks the whole swap.

### Changed

- The documentation site's toolchain pins vite 6.4.4, which closes five
  advisories in a development dependency that is not part of any image.
- The documentation and the GitHub Pages site were proofread for punctuation,
  and three README links that pointed at removed sections now point at real
  ones.
- The canary that keeps the project's test deployment on `main` waits for a
  healthy proxy before it probes, reports a probe host that is on the
  deployment's blacklist instead of blaming the WAF, and no longer replaces the
  exported blacklists with the repository's sample files when it updates.

## [3.14.2] - 2026-10-25

Security release. It fixes five advisories, two of them critical, found in a
full review of 3.14.1; upgrading is the remedy. `X-API-Version` stays 1. Read
**Action worth knowing about on upgrade** first: three fixes change what a
working deployment does.

### Security

- **Only LAN and listed sources may use the proxy, and every access restriction
  is evaluated before any allow** (GHSA-rwc6-g88c-xcxh, critical). The
  generated `http_access` rules allowed requests by destination before any rule
  looked at the client, so a client from any address could tunnel into the LAN
  on any safe port, and a hostname starting with `10.` or `192.168.` was
  forwarded to any public address. Proxy authentication, content filtering and
  time restrictions were written after `http_access deny all` and never
  evaluated; the IP blacklist blocked no destination; the cache manager was open
  to every client. A source gate now comes first, the restrictions are placed
  ahead of the allows, the IP blacklist is a destination rule, and the cache
  manager answers only localhost. The proxy authentication helper can now read
  its password file: it refused every credential, which nobody could see while
  the rule was never reached.
- **Nothing in a settings file runs as root, and a configuration that does not
  parse is never replaced by an unfiltered one** (GHSA-29vv-f64w-8x2c,
  critical, needs administrator access). The configuration generator sourced
  three settings files as root, and its check let `KEY=value command` through.
  The files are now parsed (known keys, one pattern per key, never executed),
  and the values are validated by the API, when the files are written, and on
  restore. At boot, a configuration that does not parse is regenerated once
  without the extras file, and the container exits if that does not parse
  either; it used to fall back to a base file with no DNS resolver, no egress
  default-deny, no SSL bump and no authentication, and stayed healthy. The
  watchdog replaces the live configuration only with one Squid has parsed.
- **A password change or logout ends the sessions it should**
  (GHSA-xxcf-crp3-prrj, high). Tokens are bound to the current password, so a
  password change ends every earlier session and returns a fresh pair to the
  caller. Refresh chains end seven days after the login they descend from.
  Logout revokes the access token on the server, and a refresh token passed in
  the body; the UI used to clear its token only in the browser. Two tokens issued in the same second are distinct. A failed login
  reserves its attempt before the password is checked: 40 concurrent guesses
  against a limit of 5 were all evaluated.
- **Unauthenticated clients can no longer grow backend memory or the audit
  log** (GHSA-2p9h-3hxh-292r, high). The HTTP metrics label was the raw request
  method, recorded before authentication: each invented method created a series
  that was never freed. It is folded to a fixed set. A locked-out address is
  audited and alerted once per lockout window, not once per request, and the
  audit log is pruned after a year. `/api/ws/` gets the request limit every
  other `/api/` path has.
- **A safe-cache hit in the WAF skips only the URL scan** (GHSA-xw5v-w568-j234,
  medium). After one clean GET, the same URL with a payload in an inspected
  header or in a GET body was returned clean with no inspection, no heuristics
  and no traffic-log entry. Headers, bodies and heuristics are now inspected on
  every request, only URLs whose whole request scored zero are cached, and the
  cache key hash has a per-process random seed.
- **The images are built with Go 1.27.3.** The 3.14.1 binaries were built with
  go1.27.1 and carried known standard-library vulnerabilities.
- **The web image carries the fixed libexpat, brotli-libs and libx11**, on nginx
  1.31.8. The proxy image no longer ships the unused `/usr/bin/pebble` binary
  from its base image.
- **Static assets carry the security headers.** JS, CSS and SVG were served
  without HSTS, nosniff, CSP or X-Frame-Options. `connect-src` is `'self'`
  instead of any WebSocket host, and the theme bootstrap is a file instead of an
  inline script the CSP blocked.
- **The audit CSV export writes cells starting with `=`, `+`, `-` or `@` as
  text.** A failed login stores any username, unauthenticated, and it became a
  live spreadsheet formula.
- **The MCP server (`spm-mcp` 0.2.0) is read-only unless
  `SPM_MCP_READONLY=false`**, and the traffic data it returns is marked as
  attacker-influenced. It is published to PyPI as `spm-mcp` by Trusted
  Publishing.

### Action worth knowing about on upgrade

- **Every user signs in once.** Tokens issued before 3.14.2 do not carry the
  password binding and are refused.
- **Proxy clients outside the private ranges must be listed.** The proxy accepts
  clients from 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 and
  fe80::/10. Any other client network, for example a Tailscale range
  (100.64.0.0/10), goes in `GUI_IP_WHITELIST`; until then it is refused.
- **Proxy authentication, time restrictions and content filtering now apply.**
  On 3.14.1 they were configurable but had no effect. If one of them is enabled,
  it starts restricting clients after the upgrade.
- A settings value that does not match its rule is ignored by the configuration
  generator with a warning in the proxy log, refused by the API, and skipped
  (with a warning) when a configuration backup is restored.

### Fixed

- **A domain added to the blacklist is refused at once, also for clients that
  visited it before.** Squid answered from its own DNS cache (up to six hours)
  and its HTTP cache, which the DNS sinkhole cannot reach. Squid's DNS cache is
  capped at one minute, and Squid denies blacklisted domains itself while the
  list has at most `SPM_SQUID_DOMAIN_ACL_MAX` entries (default 250,000; larger
  lists rely on the sinkhole alone, with a warning in the log).
- **The domain blacklist is capped at what dnsmasq can hold.** dnsmasq keeps
  every name in memory (about 195 MiB per million domains, measured), and the
  aggregated list Popular Lists offered got it killed for lack of memory, which
  left the proxy unable to resolve anything. `SPM_DNS_BLOCKLIST_MAX_DOMAINS`
  (default 1,000,000) bounds every path: an import that would exceed it is
  refused whole with 413, a single add at the limit is refused, the
  auto-refresh stops adding and logs it, a restore skips what does not fit.
- **Popular Lists offers only lists that load and answer.** The aggregated list
  is no longer offered; NoTracking (archived) and Talos (refuses non-browser
  clients) are removed; HaGeZi Multi Pro moves to its current URL; the URLhaus
  entry and the auto-refresh default use the malware-filter mirror, since
  abuse.ch answers 410 Gone to unauthenticated downloads.
- **The backend reaches the WAF management API.** The WAF answered 403 to the
  backend on every deployment of the shipped compose, so WAF statistics,
  category and heuristic toggles and the reconciler all failed silently. The
  backend now uses the shared service token, and the dashboard always shows its
  WAF cards and states why statistics are missing (`waf_status` in
  `/api/dashboard/summary`).
- **Bulk Add on a whitelist tab adds to the whitelist.** It wrote to the
  blacklist.
- **The web container starts when `LETSENCRYPT_DOMAIN` is set.** certbot is not
  in the image and the self-signed fallback never ran, so the container exited
  on every start. It now always starts with a certificate; the documentation
  describes the TLS options that exist.
- The live Logs feed no longer shows login events as blank rows, and the
  Dashboard no longer offers a PDF report that has no backend route.
- `scripts/restore.sh` says why it refuses a backup SQLite cannot open, instead
  of exiting silently.

### Changed

- **Releases are scanned before they are tagged.** Each image is pushed by
  digest, scanned for both architectures, and only then tagged and signed; a
  manual run is a dry run. `deploy/docker-compose.prod.yml` pins
  `${SPM_IMAGE_TAG:-v3.14.2}` instead of `:latest`, and `deploy/install.sh`
  verifies every image signature with cosign 3 when it is installed.
- Squid no longer adds an HSTS header to every proxied response.
- The documentation states what the code and the shipped compose do: container
  users and capabilities, ciphers, WAF rule counts (172 request rules, 5
  response rules, 6 heuristics), body inspection limits, and the reverse-proxy
  example (port 8443).

## [3.14.1] - 2026-09-30

UI-only. Nothing is required on upgrade and `X-API-Version` stays 1.

### Fixed

- **Search fields and icon-only buttons have an accessible name.** The filter and
  search inputs (Clients, Audit, Logs, Blacklists, the egress allowlist), the
  regex playground's period select and the copy buttons carry an `aria-label`; a
  placeholder is not a name. The mobile menu toggle also reports `aria-expanded`
  and controls the sidebar.
- **Small muted text is legible.** Text in the sidebar, the global search and the
  presets that was layered at 50-60% opacity now uses the solid muted colour.

### Changed

- `parseUtc` and `relative` (timestamps as "5m ago") exist once, in
  `ui/src/lib/utils.ts`, instead of being copied into two pages, and the change
  password form uses the shared password rule. No visible change.

## [3.14.0] - 2026-09-30

A sweep of the findings of a code-metrics audit, one category at a time. Nothing
is removed and `X-API-Version` stays 1. Read **Action worth knowing about on
upgrade** below (a one-time schema migration) and the **Changed** list for the
few behaviours that differ.

### Changed

- **The backend now vouches for the lists Squid enforces.** After writing the
  five exported lists (`ip_blacklist`, `ip_whitelist`, `domain_blacklist`,
  `dst_allow_ip`, `dst_allow_domain`) it writes `/config/lists.manifest.json`
  with a version and a sha256 per list. The proxy's watchdog hashes the bytes
  as it copies and publishes a list only if they match. On a mismatch, an
  unlisted file or an unreadable manifest it keeps the previous good list,
  retries, and logs `REFUSED` once per state. Before, a truncated list was
  copied verbatim and became the live blocklist with no signal. A backend
  that predates the manifest is still accepted, with one warning, so a
  mixed-version upgrade keeps working; the boot-time copy in
  `generate_squid_conf.sh` is not yet verified.
- The authentication handlers are given a small store (`database.AuthStore`)
  instead of the database handle. No behaviour change; the other handler groups
  still take the handle.

- **The WAF logs JSON.** Its records are structured (`log/slog`), one JSON object
  per line, like the backend's; `LOG_FORMAT=pretty` restores readable text for
  development. Anything parsing the old free-text WAF lines must be updated. The
  WAF also exposes `waf_build_info`, `waf_trafficlog_writable` and
  `waf_trafficlog_sink_dropped_total`.
- **The WAF says so when it rejects a setting.** A numeric or boolean environment
  value it cannot parse is logged and the default is used, where before it was
  dropped silently. Boolean values are now case-insensitive (`TRUE` works).
- **The backend reports a failed WAF reconciliation.** The reconciler that pushes
  the stored heuristic configuration to a restarted WAF now retries until it
  succeeds and exports `spm_waf_reconcile_total{outcome}` and
  `spm_waf_reconcile_last_success_timestamp_seconds`; the observability profile
  ships an alert, `SPMWafReconcileFailing`.
- **Notifications are delivered per channel.** Each configured channel has its own
  bounded queue and retries, so a slow or failing channel no longer delays the
  others; the failure log no longer prints the webhook URL. Queued alerts are
  drained on shutdown, and the WebSocket hub is closed after the workers stop.
- **The DNS log tailer caps its per-tick read**, as the Squid tailer already did,
  and both share one implementation.
- **Build and CI.** CI and the images build with Go 1.27 (the linters stay on
  1.26 until they can type-check 1.27); `scripts/check-image-pins.sh` fails when
  the Go, Playwright, tailscale or Squid pins drift, and the proxy image refuses
  to build with a Squid older than its floor. The WAF binary is built with
  `-trimpath` and carries its git commit.
- **Every function is now at or under cyclomatic complexity 15** (the worst was
  30). No intended behaviour change.

### Fixed

- **A domain entry could plant extra records in the DNS blocklist file.** The
  add endpoints refused a space but not a tab or a newline, and the restore
  endpoint checked nothing, so an authenticated caller (or a crafted backup) could
  store `x.test<newline>203.0.113.9<tab>update.example.com` and dnsmasq would
  answer `update.example.com` with that address for every client. Domain entries
  are now validated as DNS names at every entry point (add, import, restore and
  the automatic refresh), the exporters skip any row that contains whitespace or
  a control character, and the restore reports what it skipped as
  `skipped_entries`.

  What changes for you: a domain with a port (`example.com:8080`), a trailing
  dot, or any character outside letters, digits, hyphen, underscore and dot is
  now refused when added or imported, where before it was stored. A URL is still
  accepted and reduced to its hostname (the port is dropped). Entries already in
  your database are not removed; the exporter skips only the ones that could not
  be read back as a single line, and logs how many.

- **A failed dnsmasq write is reported.** The export used to succeed when only the
  dnsmasq blocklist could not be written; it now returns an error saying the
  Squid lists were written and the dnsmasq one was not.
- **A failed `COUNT` is an error, not a zero.** List and log endpoints no longer
  answer an empty total when the count query failed.
- **The WAF no longer latches its traffic log to `/dev/null`** after a transient
  failure: it retries and recovers, and reports the state as a metric.
- **The log feed in the UI never gives up reconnecting.** It backs off to 30 s and
  reconnects at once when the tab becomes visible or the network returns.
- **`restore.sh` refuses to restore a backup it cannot verify.** It needs
  `sqlite3` for the integrity check; pass `--skip-check` to restore without one.

### Action worth knowing about on upgrade

The database gains a schema version (`PRAGMA user_version`) and, on the first
start after upgrading, two tables are rebuilt once so that `dst_allowlist.type`
and `domain_whitelist.type` carry the same `CHECK` constraint a new database
already had. Existing databases could not receive it before, because SQLite
needs a table rebuild to add a constraint. **Take a backup first, as for any
upgrade;** the rebuild runs in one transaction and is not repeated.

It touches data only where a row already violated the constraint, and each case
is logged as a warning with a row count:

- **`dst_allowlist`:** a row whose `type` was neither `cidr` nor `domain` has its
  type re-derived from the entry (an address or CIDR becomes `cidr`, anything
  else `domain`). Such a row was listed in the UI but reached neither Squid
  file, so it now starts to take effect: an entry you believed was allowed, and
  which did nothing, will begin to allow that destination.
- **`domain_whitelist`:** a row whose `type` was anything other than `fqdn`
  (the old `url-regex` type) is **not carried over**. Nothing read those rows,
  so enforcement does not change, but they disappear from the list. Rows with no
  type become `fqdn`.

The exporter also refuses to write the lists if a `domain_whitelist` row with a
type other than `fqdn` is ever found, as it already did for `dst_allowlist`.

Nothing is required if neither table held such rows; the log line
`schema migrated` (version 2) confirms the migration ran.

## [3.13.2] - 2026-09-30

Two fixes in the UI, and a sweep of the container images the compose files
pin, which nothing had been watching, because Dependabot's docker ecosystem
reads Dockerfiles and Kubernetes YAML and never a compose file.

Nothing is required on upgrade and `X-API-Version` stays 1.

### Action worth taking if you run the observability profile

Grafana moves 11.4.0 to 13.2.3 and Prometheus v3.1.0 to v3.15.0. Both were
exercised before release: Prometheus loads all six alert rules across the
three groups, and Grafana comes up healthy and provisions the datasource
unchanged (`apiVersion: 1` is still accepted two majors later). Only the
`observability` profile is affected.

### Fixed

- **The blacklist import forms could be submitted twice.** `handleBulkAdd`,
  `handleImport` and `handleGeoBlock` had no pending state, so a second click
  sent a second POST and imported twice. The single-add form and the
  popular-list import already guarded themselves; these three did not.
- **Two-character strings that are not country codes reached the geo-import
  API.** The handler parsed inline with a length check only, so `12` and `A1`
  were accepted. It now uses `parseGeoCountries` from `lib/validation`, which
  also requires `/^[A-Z]{2}$/` and is covered by tests; the inline copy was a
  weaker reimplementation of a validator that already existed.
- **`sanitiseSort` returns the whitelist literal rather than the request
  parameter.** The two compare equal on that path, so behaviour is unchanged,
  but only one of them is a constant this codebase controls. The value is
  interpolated into a query, and keeping the caller's string alive that far is
  what a taint analyser follows; returning the literal makes the property
  provable instead of argued.

### Security

- **The images pinned in the compose files carried 462 fixable HIGH/CRITICAL
  findings between them; they now carry 14**, and the 14 are upstream's: Go
  modules vendored inside the Grafana and tailscale binaries, and Alpine
  packages not yet rebuilt.

  The one worth reading twice: `deploy/docker-compose.prod.yml` pulled
  `tailscale/tailscale:v1.80.3` while `overlay/tailscale/Dockerfile` was at
  v1.102.5. Twenty-two minor versions apart, 122 fixable findings against 5,
  and the file an operator deploys with was the one left behind, because
  Dependabot updates the Dockerfile and cannot see a compose file.

  `scripts/check-image-pins.sh` now fails when a version pinned in more than
  one place disagrees with itself, and a new CI step scans the compose-pinned
  images, deriving the list from the compose files so a later bump cannot
  leave it pointed at a version nobody runs.

### Internal

- CI runs on a daily schedule as well as on pull requests: `npm audit`,
  `govulncheck` and Trivy answer a question whose answer changes without a
  commit, and the default branch had gone eleven days without being evaluated.
- The Playwright image and `@playwright/test` are kept on one version; they
  had drifted three ways, which made every E2E test fail at 0ms: the suite
  never started.
- The UI test toolchain takes four major bumps (vitest 5, jsdom 30, jest-dom 7,
  @types/node 26) together with the Node version they require.

## [3.13.1] - 2026-09-30

A patch for one WAF bypass. `admin'--` in a **request body** scored 6 against a
threshold of 10 and passed, and a login form submits its credentials in a
body, so that was the realistic delivery of the payload rather than an exotic
one.

In a URL the same input blocked, because SQLi-018 paired with SQLi-015, which
sees the `%27` on the raw URL and adds 4. A body has no percent-encoded quote
to pair with. The rule's own comment had anticipated this and the conclusion
was never carried over.

### Fixed

- **SQLi-018 blocks a comment terminator on its own, in a body as well as a
  URL** (#266). Raising the severity alone would have been wrong: the old
  pattern `['"]\s*(?:--|#)` also matches a quote *opening* a literal that
  begins with dashes or a hash (`{"args":["--json"]}`, `"--brand-color"`,
  `"# heading"`), six of eight benign JSON and CSS samples, which is exactly
  why it could not carry a block. Requiring a word character or a closing
  paren before the quote separates the end of a quoted literal from the start
  of one: zero false positives on those samples, seven attack shapes matched.

  Three cases were added to the adversarial corpus: the two body payloads
  that used to pass, and the JSON-with-CLI-flags shape the old rule could not
  tell from an attack. The gap had been invisible precisely because the corpus
  that reports FN=0 for the WAF held no SQL-injection payload in a body at all.
  The suite now runs 41/41 with FN=0 and FP=0 across 22 categories.

### Documentation

- The published site carries Schema.org JSON-LD, an `llms.txt` in the
  llmstxt.org format, and `max-image-preview:large`. The last of these is a
  `<meta>` rather than a `robots.txt` directive on purpose: the site is a
  `*.github.io` project sub-path, and crawlers read `robots.txt` only from the
  domain root, which this repository does not own.

## [3.13.0] - 2026-09-09

Remediation of a full code-metrics audit of `1c81e762`, the 3.12.0 release
itself: 36 findings admitted, 36 closed (#303). Every security-relevant fix is
mutation-verified: the original defect restored, the test required to fail.

This is a minor, not a patch: a route that used to answer without credentials
now requires them, and an endpoint that could never report success now can.

`X-API-Version` stays `1`. No documented request or response shape changed;
the one contract change below is to a route the reference never listed as
public, and bumping the contract version would tell every client to re-verify
shapes that did not move.

### Action required when upgrading from 3.12.0

- **`GET /api/docs` now requires authentication.** **BREAKING** for any caller
  that fetched the route catalogue anonymously: it now answers `401`.
  `RegisterAPIDocs` accepted an auth middleware and never applied it, so the
  complete list of 80 routes, each with a flag naming which need no
  credentials, was served to anyone who could reach the API.
- **`POST /api/maintenance/reload-config` can now return `success`.** It could
  not before (see below). A caller that treated `pending` as the terminal
  outcome, or polled around it, should re-read `docs/api/settings.md`: the
  three outcomes and their blocking behaviour are documented there now.
- **The WAF's source layout moved.** Detection now lives in
  `waf-go/internal/engine`; `package main` is the ICAP transport. Nothing about
  the running service changes, but local patches against `waf-go/*.go` need to
  be re-applied against the new paths. The first restart after upgrading also
  publishes a new `ISTag`, so Squid drops its cached verdicts once.

### Fixed

- **`POST /api/maintenance/reload-config` could never return success.** The
  watchdog wrote `trigger_mtime` from `os.path.getmtime` (a float) and the
  backend decodes it into an `int64`, which Go's `encoding/json` refuses for
  every float form including `.0`. So every acknowledgement failed to parse,
  the handler spun for its full 8-second deadline, and only the `pending`
  branch was reachable. The stamp now comes from the trigger file's *content*,
  which the backend already writes as an integer. That removes the float, the
  filesystem timestamp granularity and any clock skew at once. The test that
  should have caught this built its fixture with `json.Marshal` from a Go
  `int64`; the regression guard now runs the real Python producer in the real
  image.
- **The watchdog dropped reload triggers.** It recorded the trigger's mtime
  *before* attempting the reload, so a reload that failed was never retried:
  the trigger looked handled. The mtime is now recorded only after the attempt.
- **A CIDR did not survive backup and restore.** The export omitted
  `dst_allowlist.type` and the restore inserted without it, so a CIDR came back
  classified as a domain and was written to the `dstdomain` ACL, where Squid can
  never match it. Under egress default-deny that is a destination the UI lists
  as allowed and the proxy refuses. The type is now re-derived on restore, and
  a `CHECK` constraint keeps the column to the two values the exporter
  understands.
- **The WAF missed `admin' OR '1'='1`.** The tautology rule's comparands were
  bare digits, so the canonical quoted form did not match. The corpus that
  reports FN=0 for the WAF contained exactly one SQL-injection case
  (`UNION SELECT`) and no tautology at all, so the gap was invisible to the
  suite that certifies the detection. Both are fixed: two rules added, four
  tautology cases added to the corpus.
- **The proxy healthcheck depended on the internet.** Its "cheap local probe"
  called `squidclient`, which is not in the image and is not packaged for
  Ubuntu 26.04, so every 15-second check fell through to proxying a request to
  an external host. Verified in an air-gapped container: the old check declared
  a healthy Squid dead. It now uses `ss` against the listening port.
- **Released binaries reported that they were not built by the release
  pipeline.** The release workflow never passed `GIT_SHA` to the image build, so
  `GitCommit` shipped as `unknown`. Confirmed against the published v3.12.0
  image.
- **The encryption key and the JWT secret were written non-atomically.** They
  were the only persisted state using a plain `os.WriteFile`: truncate in
  place, then write. A torn write there is answered by generating a *new* key,
  silently orphaning every stored credential. Both now go through the same
  create-temp/fsync/rename discipline the log-tailer offset already had.
- **The security-notification queue had no owner.** Its goroutine was never
  cancelled, waited for or drained, so alerts in flight were lost on shutdown.
  It is now tracked, cancellable and drained, and emits a heartbeat: zero
  notifications is a normal state, so silence could not previously be
  distinguished from a dead worker.
- **The WAF reported an unreadable custom-rules file as an absent one.**
  `/config` is a bind mount and the container runs read-only with dropped
  capabilities, so a permission problem is realistic, and it left an operator
  running with strictly less detection than they configured, told nothing
  distinguishable from having written no rules.

### Changed

- **The WAF's management credential is compared in constant time.** Both
  fields are always compared and the results combined with a bitwise AND, so
  the total does not reveal which one failed. This credential guards
  `/categories/toggle` (the route that can switch off SQL-injection
  inspection) on the internal bridge, where an attacker holding another
  container has a low-jitter path.
- **`POST /api/blacklists/import-geo` fetches concurrently.** Up to 50
  countries were fetched sequentially at a 30-second timeout each, inside a
  request bounded by a 60-second write timeout. Bounded at 8 in flight with a
  10-second per-feed timeout: measured 244 ms against 1.92 s for the sequential
  path.
- **Three units were refactored behind characterization suites** written
  against the pre-refactor code: `SettingsHandlers.BulkUpdate` (cyclomatic
  complexity 37 to 4), `BlacklistHandlers.Import` (41 to 8), and the WAF's flat
  package. Behaviour is unchanged and pinned.
- **The SSL-bump CA rotation procedure exists.** The code cited a documented
  procedure for the 825-day lifetime that had never been written.
  `DEPLOYMENT.md` now carries it, along with rotation for the other two keys,
  and its Updating section names the two env variables an upgrade needs.

### Added

- **Python is linted and tested in CI.** The proxy's enforcement-path sidecar
  had neither. `ruff.toml` selects beyond the default `E`/`F` (the default set
  passes on this repository, which would have made the gate decorative) and
  surfaced 19 real findings. Eight unit tests now cover the sidecar's failure
  branches.
- **A restore drill.** `scripts/restore.sh` was invoked by no test and no
  Makefile target. The drill proves it refuses a corrupt backup and that `data/`
  survives the refusal. `PRAGMA integrity_check` returns `ok` for corruption in
  headers and free space (verified directly), so the drill corrupts a data page
  and the script's message says "structural" rather than implying the backup is
  byte-perfect.
- **Prometheus alert rules**, six of them, shipped with the observability
  profile that previously ran a Prometheus with no rule files at all. Writing
  them produced the failure they exist to prevent: the first draft alerted on
  `outcome="failed"` while the code emits `"failure"`, so it would have been
  permanently inert. A test now asserts every metric name and label value used
  in the rules exists in the code.
- **Two consistency gates**: one comparing the five `/config` filenames across
  the three components that agree on them, one comparing the WAF heuristic key
  set across the seven files that enumerate it.
- **A worker heartbeat metric**, so a queue that is idle can be told apart from
  one that has died.

## [3.12.0] - 2026-09-08

Remediation of a full code-metrics audit of `19c3e90b`: 81 findings admitted,
81 closed (#261). Every security-relevant fix is mutation-verified: the
original bug restored, the test required to fail. This is a minor, not a patch:
three changes below need action on upgrade.

First release to send `X-API-Version: 1`. Releases up to 3.11.6 carried no
contract version, so the shape changes below are BREAKING relative to them.

### Action required when upgrading from 3.11.x

- **`INTERNAL_ALERT_TOKEN` must be set**, on both the `waf` and `backend`
  services. The shipped compose files no longer hand the WAF
  `BASIC_AUTH_USERNAME`/`PASSWORD`, so with no token the WAF cannot
  authenticate its block notifications and drops them, with a log line in both
  containers. `deploy/install.sh` generates one on a fresh install and appends
  one to an existing `.env` that predates the variable; set it by hand
  (`openssl rand -hex 32`) if you do not run the installer. The backend still
  accepts admin auth on that route when the token is unset, so a hand-written
  compose that still passes `BASIC_AUTH_*` to the WAF keeps working.
- **`GRAFANA_ADMIN_PASSWORD` must be set to use the `observability` profile.**
  Grafana now refuses to start without it instead of coming up on
  `admin`/`admin`. Only affects that profile; the rest of the stack is
  unaffected.
- **Requests that exceed the documented field limits are now rejected with
  400.** The `validate:` bounds on the request models were never enforced, so
  an over-long `description`, `domain` or import `url` was accepted and stored.
  A client sending values past those limits will start seeing 400s.

Two startup paths also became fatal that previously degraded silently: an
`ENCRYPTION_KEY` that is not exactly 32 bytes of hex, and a failure to export
the blacklists to `/config`. Both refuse to start and name the remedy.

### Security

- **The WAF no longer holds the admin credential.** It authenticates to
  `POST /api/internal/alert` with `INTERNAL_ALERT_TOKEN`, scoped to that one
  route and compared in constant time. The container that parses
  attacker-controlled request bodies previously carried
  `BASIC_AUTH_USERNAME`/`PASSWORD`: full control of the management API, over
  plain HTTP on the internal network. (SECURE-AUTH-02)
- **`./data` is no longer mounted into the WAF or the proxy.** It holds
  `.jwt_secret` (signs every session token), `.enc_key` (decrypts every stored
  notification credential) and the database. Reachable now only by the backend
  that owns it. (SECURE-SEC-01)
- **The login lockout is enforceable again.** nginx sent
  `$proxy_add_x_forwarded_for`, which prepends the client's own header, and the
  left-most entry was taken as the client address, so an attacker rotating
  `X-Forwarded-For` never accumulated failures under any key and
  `MAX_LOGIN_ATTEMPTS` did nothing. (SECURE-AUTH-01, SECURE-AUTH-03)
- **JWT revocation fails closed.** An unreadable revocation store was read as
  "nothing is revoked". Tokens issued before the process started are now
  refused while the store is unavailable; tokens issued since are known to this
  process and still work. `/api/logout` answers 500 when the revocation cannot
  be persisted, instead of 200 for a token that comes back after a restart.
  (SECURE-ERR-02, SECURE-ERR-03)
- **Grafana no longer ships with `admin`/`admin`** in the production compose
  file, the one `install.sh` deploys. (SECURE-CONF-05)
- **The proxy CA and the htpasswd file.** The CA is 825 days behind a
  `umask 077` rather than 3650 days with a world-readable key; the basic-auth
  password is hashed through `openssl passwd -6` on stdin instead of `htpasswd
  -bc`, which put it in `argv`. (SECURE-SEC-03/04/05)
- **`WAF_FAIL_OPEN` reaches the data plane.** It now derives the ICAP
  `bypass=` directive; previously the switch existed and changed nothing.
- A sensitive setting whose encryption fails is refused with a 500 rather than
  written in cleartext with a 200, and a value that fails to decrypt is
  returned empty with `decrypt_failed` rather than as raw `enc::` ciphertext
  that the next Save re-encrypted, destroying the secret. (SECURE-ERR-04,
  SECURE-ERR-06)

### Added

- `internal/validate` enforces the `validate:` struct tags (`required`,
  `omitempty`, `min`, `max`, `oneof`) at all 11 request-decode sites. Strings
  are measured in runes. No new dependency. (SECURE-DOM-02)
- **CI quality gates that are real:** `golangci-lint` on both Go modules with an
  explicit, justified exclusion list; `shellcheck`; a squid-config fixture suite
  that runs the real generator *and the real entrypoint* in the real image; a
  WAF coverage floor; and a check that the WAF heuristic key set stays identical
  across its 7 files. `gosec` no longer excludes G104. (SECURE-QUAL-01,
  SECURE-TEST-01)
- `scripts/restore.sh`, which verifies backup integrity **before** swapping.
  (SECURE-DATA-02)
- `X-API-Version` on every response, deliberately separate from the build
  version. (SECURE-API-03)
- Prometheus now measures the product's own outcome, requests allowed vs
  blocked, counted where every log line is already parsed. (SECURE-OBS-01)

### Changed

- **BREAKING** (`X-API-Version: 1`): `GET /api/analytics/clients` returns the
  collection under `data`, not `data.clients`. Every list endpoint now goes
  through one helper: collection under `data`, pagination under `meta`. The
  top-level `total`/`limit`/`offset` are still emitted and marked deprecated,
  so the old pagination shape stays reachable for a release. (SECURE-API-02)
- **BREAKING** (`X-API-Version: 1`): Backup Config exports a versioned
  envelope carrying the five lists (both blacklists, both whitelists, the
  egress allowlist) alongside the settings. It previously exported the settings
  table alone, so an operator who exported before a risky change and imported
  afterwards had restored only the toggles. The v1 import shape is still
  accepted. (SECURE-DATA-04)
- **BREAKING** (`X-API-Version: 1`): 14 handlers stopped passing `err.Error()`
  into the contractual `detail` field, so a 500 no longer returns whatever the
  SQLite driver said. They return a stable detail plus a machine-readable code
  and log the cause. The 400s that echo the caller's own input keep their
  message. (SECURE-API-04)
- One name for the client address in a log record: `source_ip`, which the
  schema and the highest-volume insert already used. It was previously carried
  as `client_ip` in the WebSocket payload, `source_ip` in the DB insert and
  `ip_address` in the clients endpoint. (SECURE-DOM-08)
- Config reload is acknowledged rather than assumed. The watchdog writes back
  the trigger's own mtime and both return codes; the handler reports "success"
  only when the proxy applied it, an explicit error when it refused and kept
  the previous config, and "pending" when nothing answered. (SECURE-ARCH-02)
- `/api/docs` is walked from the live router instead of hand-maintained. The
  hand-written list had drifted to 63 entries against 81 routes, silently
  omitting the entire egress-allowlist resource and `POST /api/auth/refresh`.
  A test asserts the catalogue and the router agree. (SECURE-API-01)
- `generate_squid_conf.sh` is the sole producer of `squid.conf`. 407 of
  `startup.sh`'s 490 lines were a byte-identical copy of it, so every unguarded
  mutation ran twice and every security edit had to land in two files or the
  boot path and the reload path diverged, which they had. (SECURE-ARCH-01)
- `handleReqmod` is split into named inspection stages: CCN 48 → 13, 226 → 50
  NLOC, every extracted helper CCN ≤ 8. Verdicts pinned by a characterization
  suite before the split and byte-identical after. (SECURE-QUAL-02)

### Fixed

- **Log ingestion dropped records.** `bufio.Scanner` reads ahead, so seeking to
  the file position after an early break skipped every line already buffered:
  476 of 12,000 in a mutation test. Consumed bytes are now tracked explicitly.
- **Log ingestion could OOM the backend during recovery.** A tick's batch was
  sized by the backlog, so a backend down for an hour read every line since the
  saved offset into one slice against a 128M limit, was killed, and re-read the
  same backlog on restart. Batches are bounded and transactional, and the
  offset is persisted per batch. (SECURE-SCAL-02)
- **The blacklist export could publish a truncated ACL.** Every write to the
  enforcement path, exports and watchdog copies, is now atomic (temp file,
  fsync, rename, directory sync) and serialized. The startup export is fatal on
  failure: a proxy enforcing rules that no longer match the database must not
  start silently. (SECURE-DATA-01)
- **The squid config generator always exited 1**, because its last line is a
  `[ -f … ] && cp` whose short-circuit becomes the exit status. Shipped
  alongside the watchdog change that makes a non-zero return refuse to
  reconfigure, every config reload would have stopped reaching the proxy while
  the container reported healthy. Found by the new fixture suite.
- **The proxy container could come up with no squid and no watchdog.** The
  generator is sourced by `startup.sh`, and a bare `exit 0` in it terminated
  the entrypoint before the swap init and the supervisord hand-off. It now
  returns when sourced and exits when executed. The fixture suite runs the real
  entrypoint end to end.
- A lost update in the WAF heuristics: `getClientState` returned a pointer and
  released the mutex before the caller re-acquired it, so an eviction in the gap
  left the request writing state into an object nothing would read again. Both
  accesses were locked, so the race detector could never see it.
  (SECURE-CONC-04)
- Supervisord no longer gives up on squid or the watchdog after a finite retry
  count: it marked them FATAL and kept running as PID 1, so nothing recovered
  the container and a transient failure became permanent. (SECURE-REL-01)

### Removed

- `RestoreConfigRequest`, `SettingUpdate` and `SettingsBulkUpdate` from
  `internal/models`: unreferenced, and two of them described request shapes the
  API does not accept. They read as a contract and were not one.

## [3.11.6] - 2026-08-03

Pre-release hardening pass (360° audit round 1): accessibility, performance,
SEO, and polish. No functional/API changes.

### Added

- Docs "How it compares" table now lists **Zion**, the single-binary Rust TLS
  reverse-proxy + WAF that complements SPM (ingress vs egress). (#217)
- Docs site SEO: Open Graph / Twitter card meta, per-page canonical + `og:url`,
  a generated `sitemap.xml`, and `robots.txt`. (#215)

### Changed

- **Accessibility pass** across the UI: Clients rows are keyboard-operable via a
  real "Details" button (no invalid `role` on `<tr>`); the device-setup OS
  switcher is a proper ARIA tablist (roles, `aria-selected`/`-controls`, roving
  tabindex, arrow-key nav); form labels in Settings/Blacklists are associated via
  `id`/`htmlFor`; login errors announce with `role="alert"`; tag and icon-only
  controls get accessible names. (#215, #218)
- **Performance:** `IpBadge` reads the asset-tag map from a shared, parse-once
  store (`useSyncExternalStore`) and is memoized, which removes up to ~200 synchronous
  `localStorage`/`JSON.parse` calls per streamed log line in the Logs table. (#215)
- Shared recharts tooltip style extracted to `lib/chart.ts`; App reuses the
  tested `isTokenExpired()` helper instead of an inline JWT decode. (#218)

### Fixed

- Guard a divide-by-zero in Threat Intel that could produce `NaN` bar
  widths/opacity when the top bucket had a zero count. (#215)
- Sanitize the backend-provided update URL before using it as a link `href`
  (allowlist `http`/`https`; unsafe values render as non-links). (#218)
- Clear copy-confirmation timers on unmount; surface real failures (auth/5xx/
  network) instead of silently treating every error as "already exists" in the
  Settings bulk domain-import buttons. (#218)
- Page headers wrap on narrow viewports (no horizontal overflow at 375px); the
  demo terminal SVG respects `prefers-reduced-motion` and its summary lines wrap
  instead of overrunning the canvas. (#215, #218)

## [3.11.5] - 2026-08-02

### Added

- **Docker Hub images.** The signed multi-arch images are now mirrored to Docker
  Hub alongside GHCR (gated on `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN`), for
  easier discovery and `docker pull`.
- **Config-matrix plane** in the adversarial harness (Phase 5): flips a WAF
  rule-category setting through the real backend→WAF path and asserts the live
  data plane changes accordingly (a disabled category's attack passes; another
  still blocks; re-enable blocks again). The `make adversarial` suite is now five
  planes: block-matrix · API attacker · bench/latency · config-matrix · resilience.

### Changed

- **Docs / positioning.** README reframed as a **self-hosted Secure Web Gateway
  (SWG)** with an expanded comparison table, a "Tested like an attacker" section
  surfacing the adversarial harness (`WAF: 21 categories · FN=0 gated`), an
  animated demo, and a Support section. No application-code changes in the docs
  pass.

## [3.11.4] - 2026-08-02

### Added

- **Adversarial e2e harness** (`tests/adversarial/`, `make adversarial`): drives
  attacker-style traffic against the running product in an isolated sandbox and
  gates on security regressions, as a new **Adversarial block-matrix (proxy +
  WAF)** CI job. Four planes: (1) data-plane **block-matrix** through the real
  forward proxy + WAF/ICAP (false-negative/positive gate), (2) **API attacker**
  against the backend auth boundary (auth-bypass, forged/tampered JWTs, login
  SQLi, rate-limit), (3) **bench/latency** (k6, proxied p95 + ICAP overhead), and
  (4) **resilience** (WAF fail-closed on loss + self-heal). (#200)
- **Correlation event-id in the proxy access log.** The WAF stamps
  `X-WAF-Event-Id` on the 403 it returns via ICAP; Squid's new `spm` logformat
  carries it as an 11th field, and it lands in a new `proxy_logs.event_id`
  column, so a blocked request in the Logs page / analytics joins end-to-end to
  its WAF traffic-log record and notification. (#107)

### Changed

- **WAF pre-filter (performance).** Before evaluating the ~170 RE2 rules, the WAF
  screens the input with an in-repo Aho-Corasick automaton over required-literal
  keywords derived programmatically from the patterns, skipping the rule set on
  benign traffic (~4.4× faster on benign input). Sound by construction: rules
  with no extractable required literal always run, verified by a 170/170
  rule-positive coverage test + a differential-equivalence fuzzer. (#110)

## [3.11.3] - 2026-08-02

### Changed

- **React Router upgraded v7 → v8** (`react-router@8.3.0`; the `react-router-dom`
  package is dropped in v8, so all imports move to `react-router`). This clears
  **GHSA-qwww-vcr4-c8h2** (RSC-mode CSRF, fixed in 8.3.0), the last remaining
  entry in the CVE-audit allowlist. `scripts/npm-audit-allowlist.json` and
  `.trivyignore` are now empty: the `npm audit` + Trivy gates pass with **zero**
  standing exceptions.

### Also

- WAF heuristic toggles are now wired end-to-end (runtime, no container restart);
  see [#102].

[#102]: https://github.com/fabriziosalmi/secure-proxy-manager/issues/102

## [3.11.2] - 2026-07-25

### Security

- **Logout / token-revocation bypass via alternate JWT spelling
  ([GHSA-j5fj-8wxc-gvmj], CWE-613, CVSS 6.3).** The revocation blacklist is keyed
  by the SHA-256 of the compact JWT string, but `golang-jwt` decodes Base64URL
  non-strictly by default: a token whose final signature character is swapped for
  an equivalent spelling (only unused bits differ) decodes to the same signature
  bytes, so it still validates, yet hashes to a different blacklist key. A
  holder of a valid token could therefore keep authenticating after logout, and
  defeat one-time refresh-token rotation, using an equivalent spelling. Fixed by
  pinning `jwt.WithStrictDecoding()` at all three parse sites (`ValidateJWT`,
  `ValidateRefreshToken`, `tokenExpiry`), so only the canonical spelling parses
  and the string↔token identity the blacklist relies on is restored. Adds an
  HTTP-level regression test. Reported under coordinated disclosure by a UC
  Berkeley security research project: Corban Villa, Sohee Kim, and Austin Chu.

[GHSA-j5fj-8wxc-gvmj]: https://github.com/fabriziosalmi/secure-proxy-manager/security/advisories/GHSA-j5fj-8wxc-gvmj

## [3.11.1] - 2026-06-29

### Fixed

- **Proxy 502 after the dns (or waf) container is recreated.** squid bakes the
  dnsmasq IP (`dns_nameservers`) and the WAF ICAP IP into its config at
  generation time; when those containers are recreated they get new IPs, leaving
  squid pointing at dead addresses: every request 502s (dns) or skips ICAP
  (waf) until the proxy is manually restarted. The in-container watchdog now
  tracks the resolved dns/waf IPs and, on drift, regenerates the squid config
  and reconfigures in place (self-healing within ~2s, no proxy restart). This
  surfaced live during the 3.11.0 dev deploy (a partial rebuild recreated dns
  but not the proxy). A full `compose up` after a full build was already safe via
  dependency ordering; this covers partial deploys and ad-hoc recreates too.

## [3.11.0] - 2026-06-29

Hardening sweep across CI/release rigor, UX correctness, deployment robustness,
and adoption, driven by a focused audit after the 3.10.3 to 3.10.5 deploy churn.

### Added

- **CI now catches the class of bug that shipped green.** The e2e smoke no longer
  `chmod -R a+rwX ./logs` (that masking hid the dns capability/permission bug);
  it owns `./logs` by a non-container UID so the real cap path is exercised. A
  new `validate-compose` job runs `docker compose config -q` on **both** the dev
  and the prod compose (the prod file install.sh ships was never parsed in CI). A
  new `version-sync` job (+ `scripts/check-version-sync.sh`) fails on version
  drift across version.go / package.json / package-lock.json / CHANGELOG.
- **WAF_DISABLED_CATEGORIES** is now passed to the waf service (it was read by
  waf-go but never wired into the container).

### Changed

- **dns healthcheck** resolves an external name through dnsmasq instead of
  `nslookup localhost`, so a broken upstream-forwarding path is detected.
- **install.sh**: backs up `./data` before an upgrade (DB-migration safety),
  smoke-tests the forward proxy and prints `docker compose ps` before declaring
  success, and generates a typeable admin password.
- Documented the proxy's intentional full-capability retention as a guardrail in
  both compose files (so a future "harden everything" change can't reproduce the
  dns bug on the data plane).
- Adoption: README badges + docs-site link + a "How it compares" table; a
  SECURITY.md "Verifying release images" (cosign/SBOM) section and refreshed
  Supported Versions; removed stale version strings.

### Fixed

- **WAF heuristic toggles (#102, UI part):** SetupWizard/Presets wrote
  `heuristic_*` keys while Settings used `waf_h_*`, so selections never
  round-tripped. Unified on `waf_h_*` (matching the WAF's `WAF_H_*` env), and
  corrected the misleading "Proxy restarted" save copy.
- **React Query "data undefined" crash class:** all queryFns now unwrap the API
  envelope via shared `lib/api` helpers (null-coalescing) instead of raw
  `r.data.data`, which threw on an error/empty/304 response.
- Light-mode chart tooltip (was a hardcoded dark colour); mobile horizontal
  overflow on the Blacklists and Egress Allowlist tables; the Logs page
  cold-start copy ("waiting for traffic" instead of "no logs match your search");
  `.env.example` `TAILSCALE_AUTHKEY` → `TS_AUTHKEY` and a documented
  `PROXY_BIND_IP`; a bogus `#nosec G704` (→ G107) in the backend.

## [3.10.5] - 2026-06-29

### Fixed

- **DNS container still unhealthy on deploy (follow-up to 3.10.4).** The real
  cause was not the log file's owner but `cap_drop: ALL` on the dns service:
  without `CAP_DAC_OVERRIDE`, even root cannot create/write dnsmasq's query log
  on the shared `./logs` bind-mount (owned by the proxy's UID), so dnsmasq looped
  on `cannot open log …: Permission denied` and the container never went healthy.
  Add `CAP_DAC_OVERRIDE` to the dns service and run `dnsmasq --user=root` so it
  keeps that capability to write the log. Verified end-to-end against a
  restrictive bind-mount with the exact runtime caps (dnsmasq healthy, log
  written, no permission error). The proxy was unaffected because squid runs as
  the same UID that owns `./logs`.

## [3.10.4] - 2026-06-29

### Fixed

- **DNS container unhealthy on real deploys (regression in 3.10.3).** The
  docker-decouple pointed dnsmasq's query log at `/var/log/dnsmasq.log` on the
  shared `./logs` bind-mount so the backend DNS tailer could read it, but the
  unprivileged user dnsmasq drops to could not write the root-owned file and
  exited in a restart loop (`cannot open log …: Permission denied`). The log is
  now `chown`ed to the `dnsmasq` user and dnsmasq runs with `--user=dnsmasq`, so
  it works regardless of the host directory's ownership. (CI masked this by
  making `./logs` world-writable; real deploys do not.)

## [3.10.3] - 2026-06-29

### Added

- **DNS sinkhole tailer.** The backend now tails the dnsmasq log and records
  blocked DNS resolutions into `proxy_logs`, correlating each block back to the
  client that queried it. The query→client correlation cache is bounded (2-minute
  TTL + 8192-entry hard cap) so it can no longer grow unbounded over the process
  lifetime.

### Changed

- **Docker client decoupled from handlers/workers.** Blacklist reloads and the
  dnsmasq reload signal now go through a shared `.reload-dns` file instead of the
  Docker API, so the analytics/maintenance handlers and the blacklist-refresh
  worker no longer depend on a Docker socket.

### Performance

- **Analytics conditional GETs.** Read-heavy analytics endpoints now emit an
  `ETag` and honour `If-None-Match`, returning `304 Not Modified` for unchanged
  payloads on repeated dashboard polls.
- **Domain blacklist snapshot cache.** `DomainStats` caches the blacklist
  (30-second TTL) instead of reloading the whole `domain_blacklist` table on
  every request.

### Fixed

- **Login page logo.** The login screen showed a generic shield icon instead of
  the brand eye logo used by the favicon and the rest of the UI.
- **ClientSetup contrast in light mode.** The setup command block used hardcoded
  near-black/emerald colors; it is now theme-aware while keeping the dark
  terminal look in dark mode.

## [3.10.2] - 2026-06-28

### Changed

- **Theme & UI Decoupling.** Decoupled light, dark, and auto themes. Extracted theme state to a new ThemeProvider, resolved dark mode contrast issues, and added light mode support with dynamic glassmorphism and chart variables. Added theme selection widgets to the Sidebar and Settings.

## [3.10.1] - 2026-06-27

### Added

- **Settings quick-nav.** A full-width sticky chip bar under the Settings header
  jumps to each section (Proxy, Notifications, DNS & WAF, Access, Certificates,
  Security, Account) and highlights the active one as you scroll. Makes the long
  Settings page far quicker to navigate.

## [3.10.0] - 2026-06-27

### Added

- **Observability stack.** The backend now exposes Prometheus metrics at
  `/metrics` (internal network only: nginx does not proxy it): RED metrics per
  matched route (`spm_http_requests_total`, `spm_http_request_duration_seconds`,
  `spm_http_requests_in_flight`), database connection-pool gauges
  (`spm_db_connections_*`), per-worker heartbeats
  (`spm_worker_last_success_timestamp_seconds`), build info, plus the standard
  Go runtime/process collectors. A structured zerolog access log is emitted for
  every request. The WAF gains a REQMOD latency histogram
  (`waf_reqmod_duration_seconds`) so p50/p95/p99 are derivable. An **opt-in**
  `observability` Docker Compose profile ships Prometheus + Grafana (localhost
  -bound, auto-provisioned datasource): `docker compose --profile observability up -d`.
- **Real readiness probe.** New `/readyz` (+ `/livez`, `/api/ready`) that pings
  the database (`PingContext` + `SELECT 1`) and returns `503` when it is
  unreachable. The container healthcheck now probes readiness, not bare
  liveness, so a wedged/locked SQLite surfaces as an unhealthy container instead
  of a falsely healthy one.

### Changed

- **WAF anti-evasion normalization.** Inline SQL/HTML comments are stripped
  (replaced with a space, matching how the DB/HTML parser tokenizes), so
  `UNION/**/SELECT` and `<scr<!-- -->ipt>` are caught while non-keyword splits
  like `UN/**/ION` are not false-positived. Input is NFKC-folded so fullwidth /
  homoglyph keyword variants (`＜script＞`, `ＳＥＬＥＣＴ`) collapse to the ASCII the
  rules expect (pure-ASCII requests skip the fold via a fast path).
- WAF traffic feature log falls back to a writable tmpfs path when `/data` is
  read-only instead of silently becoming a no-op, and over-broad custom rules
  (matching the empty string or every benign sample) are rejected at load.

### Security

- **Egress default-deny now fails closed.** If the Squid deny-rule injection
  cannot be verified (anchor drift), startup retries with a tolerant anchor and,
  failing that, denies all localnet egress rather than silently reverting to
  default-allow.
- **WAF ICAP responses carry an `ISTag`** (RFC 3507), derived from a ruleset
  hash and bumped on category toggles, so Squid invalidates cached allow/block
  verdicts when rules change.
- **Refresh-token rotation replay race closed** via an atomic consume-once
  revoke; `RestoreConfig` and bulk settings updates are now transactional.
- JWT expiry for the revocation blacklist is read from a **signature-verified**
  token (was `ParseUnverified`), closing a CodeQL `go/missing-jwt-signature-check`
  finding.
- `iptables` PREROUTING redirect rules are made idempotent (no duplicates across
  restarts).
- New coverage-gap signals so detection holes are observable rather than silent:
  oversize request bodies (`waf_body_truncated_total` + a corroborating score),
  compressed/uninspectable responses (`waf_respmod_uninspectable_total`), and
  shed forensics/alerts (`waf_trafficlog_*`, `waf_notify_dropped_total`).
- Dependency bumps clearing HIGH advisories: `form-data` 4.0.6, `undici` 7.28.0,
  `vite` 8.1.0 (UI), and `golang.org/x/crypto` 0.53.0 / `golang.org/x/net`
  0.56.0 kept current in the Go modules.

### Tests

- SSRF/IP-safety kill-switch (`netguard`) raised from 0% to a full table-driven
  matrix; added tests for ISTag, readiness, the refresh-token race, the
  observability middleware, the WAF latency histogram, and the new normalization
  /evasion paths.

## [3.9.0] - 2026-06-15

### Added

- **Egress destination allowlist (default-deny mode).** Opt-in via a new
  "Default-deny egress" toggle in Settings: a client behind the proxy may then
  reach only the destinations on the new **Egress Allowlist** (CIDR/IP or
  domain); everything else is denied. This turns the forward proxy from
  default-allow-destination into default-deny-destination, the basis for a
  sovereign / data-residency egress. Includes a managed allowlist page, a REST
  API (`/api/egress-allowlist`), and Squid `dst`/`dstdomain` enforcement driven
  by the existing list + toggle plumbing. Off by default.

### Security

- Bump Go 1.24 → 1.26, clearing newly-disclosed Go standard-library advisories
  (net/http, net, crypto/x509, net/textproto) that have no 1.24 patch.
- Bump esbuild to 0.28.1 (devDependency), clearing a HIGH npm advisory
  (GHSA-gv7w-rqvm-qjhr; affects the dev server only, not the production build).

## [3.5.0] - 2026-06-04

### Added

- **Audit Log page (#82).** A paginated, filterable view of administrative
  actions (logins, blacklist and settings changes, maintenance) with
  per-action badges and CSV export, backed by the existing `/api/audit-log`.
  Backend audit coverage was widened to also record blacklist additions and
  settings changes.
- **Clients page (#83).** A sortable table of source IPs (requests, blocked,
  block rate, last seen) with a per-client drill-down drawer (top destinations
  with blocked counts, recent requests), backed by an enriched
  `/api/clients/statistics` and a new `GET /api/clients/{ip}/details` endpoint.
- **Service-status panel in Settings (#84).** Live proxy up/down, listen
  address, version, clients seen, 24h request/block counts and cache hit rate
  at the top of the page. The setting cards now flow into two columns on wide
  screens to cut the scrolling, and `/api/status` reports the configured
  `proxy_port` from the database instead of a hard-coded value.
- **End-to-end CI smoke job (#85).** A new `E2E (compose up + smoke)` job runs
  the whole stack with `docker compose up` and exercises the core path
  (service health, proxy egress, the blacklist watchdog, the Squid→backend log
  pipeline, and the audit log), so fresh-deploy breakage can no longer ship
  green. It is enforced as a required status check via branch protection.

### Changed

- **No movement on hovered data.** Table rows now highlight with colour only;
  the previous `transform: translateX(2px)` on `.row-hover`, which shifted
  every row under the cursor, was removed across the Logs, Blacklists, Clients
  and Audit tables.

## [3.4.6] - 2026-06-04

### Fixed

- **A fresh `docker compose up` now works end-to-end (#80).** Six bugs broke a
  clean deploy and none were caught by CI (which builds the images but never
  runs the stack): the backend could not write its bind-mounted volumes
  (SQLite `CANTOPEN`; it now runs as root like the sibling proxy/dns/waf
  containers, because su-exec/gosu privilege drop fails on Proxmox/unprivileged
  LXC); `dns` crash-looped on a missing `config/dnsmasq.d/` (now shipped via a
  `.gitkeep`); the proxy and dns had no internet egress (they sat only on an
  `internal: true` network; both are now also on `frontend`); the blacklist
  watchdog never started (it was generated at runtime; it is now shipped as
  `proxy/blacklist_watchdog.py` and registered statically in supervisord); and
  the dashboard / Logs page stayed empty because Squid's `0640` access.log was
  unreadable by the backend container (the watchdog now re-asserts `0644`).
- **WebSocket log-stream keep-alive (#79).** The server now sends protocol-level
  pings (browsers answer automatically), so the stream no longer dies roughly
  every 90 s and reconnects. Removed the dead client-side text `ping`/`pong`
  and corrected the WebSocket API docs (authentication failures are HTTP 401
  before the upgrade, not WebSocket close codes).

### Security

- **react-router `7.13.1` → `7.16.0` (#76)** clears five advisories, including a
  turbo-stream RCE (`GHSA-49rj-9fvp-4h2h`) and two XSS issues.
- **CI `npm audit` gate tightened from `critical` to `high` (#78)** so this
  class of advisory fails at PR time instead of shipping green.

## [3.4.5] - 2026-06-04

### Fixed

- **proxy: live blacklist reload**: added `blacklist_watchdog.py` (Python 3,
  runs under supervisord) that polls `/config/{ip,domain}_blacklist.txt` every
  2 s and calls `squid -k reconfigure` when either file changes.  Previously
  the backend updated the database and rewrote the config files but Squid only
  picked up the new rules on a container restart.
- **proxy: ssl_db ownership**: `chmod 700 /config/ssl_db` replaced by
  `chown proxy:proxy /config/ssl_db && chmod 750`.  The old mode blocked Squid
  (running as `proxy`) from writing dynamic certificates during SSL bump.
- **proxy: log world-readable**: added `chmod 755 /var/log/squid` so the
  backend container (different UID) can read `access.log` for real-time
  analytics without requiring a shared group.
- **backend-go: version bump** `3.4.4` → `3.4.5`.

## [3.4.4] - 2026-05-05

### Security

- **axios `^1.13.6` → `^1.16.0`**: patches 13 high-severity CVEs in the UI:
  prototype pollution, CRLF injection, header injection, `no_proxy` bypass
  SSRF, and authentication bypass. `follow-redirects` is now pinned to
  `^1.16.0` via override (auth-header leak on cross-domain redirects).
- **postcss `^8.5.8` → `^8.5.10`**: fixes XSS via an unescaped `</style>`
  sequence; applied as a dependency override in both `ui/` and `docs/`.
- **vite `^6.4.2`**: pinned via override in `docs/` (path-traversal in
  optimised-deps `.map` handling).

### Documentation

- **README and VitePress site audited end-to-end against the codebase.**
  Every numeric and structural claim was checked against `backend-go/`,
  `waf-go/`, `proxy/`, `dns/`, `ui/`, `docker-compose.yml`, and
  `.env.example`. 15 files updated, +882/-679 lines.
- **WAF counters corrected**: 175 regex rules across 23 categories
  (previously documented as 166/21) plus 7 behavioural heuristics and 3
  ML-lite checks (DGA, typosquatting, safe-URL cache).
- **Authentication coverage rewritten**: documented Basic and JWT bearer
  side-by-side; `/api/auth/login` returns access + refresh tokens; added
  reference entries for `/api/auth/refresh`, `/api/logout`, `/api/audit-log`,
  `/api/dns/detect`, `/api/notifications/test`, `/api/security/cve`,
  `/api/waf/categories[/toggle]`, `/api/waf/test-rule`, `/api/internal/alert`.
- **Removed non-existent endpoints** from the reference: `/api/security/scan`,
  `/api/maintenance/optimize-cache`, `/api/analytics/report/pdf` (the PDF
  report is wired in the UI but not yet ported to the Go backend; tracked
  in the roadmap).
- **Environment variables aligned with `docker-compose.yml`**:
  `REQUEST_TIMEOUT` default 120 (previously documented as 30);
  `CORS_ALLOWED_ORIGINS` default `https://localhost:8443` (previously
  `http://localhost:8011,http://web:8011`); dropped phantom
  `MAX_RETRIES`, `BACKOFF_FACTOR`, `RETRY_WAIT_AFTER_STARTUP`,
  `DATABASE_PATH`; added `SECRET_KEY`, `PROXY_BIND_IP`, `PROXY_IP`,
  `GUI_IP_WHITELIST`, `WAF_DISABLED_CATEGORIES`, `TS_AUTHKEY`,
  `TAILSCALE_HOSTNAME`, `LETSENCRYPT_*`.
- **Bulk settings endpoint body** corrected to a flat name → value object
  (the documentation previously claimed `{settings: [{name, value}, …]}`,
  which the handler never accepted).
- **Database export redaction**: documented that columns named `password`,
  `secret`, or `token` are redacted (the docs previously listed six
  hard-coded setting keys that did not match the implementation).
- **Custom Squid configuration path** corrected to
  `/config/custom_squid_extra.conf` (the legacy `custom_squid.conf` is
  migrated automatically by `proxy/startup.sh`).
- **Transparent-proxy iptables snippet** corrected: HTTPS (443) is now
  redirected to `3128`, not the typo'd `3129`.
- **Architecture page rebuilt** to match `docker-compose.yml`: service is
  named `web` (Nginx + compiled SPA, host ports `80`, `443`, `8011`,
  `8443`), backend is Go (chi router) bound to `127.0.0.1:5001`,
  `proxy-internal` network is declared `internal: true`.
- **Popular blocklist names** synchronised with the UI catalogue (Firehol
  Level 1, Spamhaus DROP/EDROP, Emerging Threats, CINS Army, Stamparm
  Ipsum, Blocklist.de, Talos; Aggregated Blacklist, StevenBlack Unified,
  URLhaus, Phishing Army, OISD Big, HaGeZi Multi Pro, NoTracking,
  DanPollock).
- **VitePress site hygiene**: off-topic `INTEGRATION_ARCHITECTURE.md`
  removed from the sidebar and excluded from the build via `srcExclude`;
  `cleanUrls` and `lastUpdated` enabled. `vitepress build` completes with
  zero errors.
- **README cleanup**: stray broken code block in the *Updating* section
  removed; removed the dead `backend/` (legacy Python) entry from the
  project-structure tree (the directory no longer exists).

### Build / housekeeping

- All builds pass: UI build, UI tests `127/127`, VitePress docs build.

## [3.4.3] - 2026-05-05

### Security

- **WAF LAN bypass fixed (CRITICAL)**: `isLANHost` previously used a naive
  `strings.HasPrefix(host, "172.2")` check, which incorrectly classified the
  entire `172.200.0.0/8` public range (and similar) as LAN: traffic to those
  IPs bypassed all WAF inspection. Replaced with `net.ParseIP` +
  `IsPrivate / IsLoopback / IsLinkLocal{Unicast,Multicast} / IsUnspecified`,
  with regression tests for `172.200.0.1`, `172.255.255.255`, `100.64.0.0/10`
  (CGNAT: must be inspected), `[::1]:port`, `fe80::`, and `fc00::`.
  Verified live: 5 forced requests to `172.200.0.1` increased WAF
  `total_requests` by 5 (previously 0); 3 SQLi probes returned HTTP 403.
- **JWT type confusion fixed (HIGH)**: `ValidateJWT` did not check
  `claims["type"]`, so a 7-day refresh token could authenticate every API
  call as if it were a short-lived access token. Refresh tokens are now
  rejected on the access path; the blacklist lookup also moved to AFTER
  signature validation to avoid leaking revocation state via timing.
- **WAF management endpoint OOM fixed (MEDIUM)**: `/categories/toggle`
  now bounds request body via `http.MaxBytesReader` (4 KB).
- **DNS auto-discovery SSRF guard (MEDIUM)**: `/api/dns/detect` now
  rejects user-supplied subnets outside RFC1918 / loopback (`8.8.8`,
  `100.64.0`, `169.254.169` → 400) and gates concurrent scans to 2.
- **Docker client URL escaping**: container name and signal parameters
  on `KillContainer` / `RestartContainer` / `ExecContainer` are now
  passed through `url.PathEscape` / `url.QueryEscape`.
- **WAF log injection neutralised**: log lines emitting attacker-
  controlled hosts, URLs, domains, and typo-target/technique fields now
  use the `%q` verb so embedded CR/LF/ANSI escape sequences cannot
  forge or pollute log entries.
- **Squid hardening**: positive method allowlist (`Safe_methods` =
  GET/HEAD/POST/OPTIONS/CONNECT) added on top of the existing
  dangerous-method denylist; outbound TLS now requires
  `NO_SSLv3,NO_TLSv1,NO_TLSv1_1` and a cipher suite mandating ECDHE
  forward secrecy + AEAD (AESGCM/CHACHA20).
- **Silent-error swallowing fixed**: `RevokeJWT` DB persistence,
  `loadOrGenerateEncKey`, and `loadOrGenerateSecret` no longer ignore
  write errors (silent failures here would have rotated the encryption
  key on every restart, making encrypted settings unrecoverable).

### Added

- **WAF Prometheus `/metrics` endpoint**: unauthenticated text-exposition
  emitting only aggregate counters: `waf_requests_total`, `waf_blocked_total`,
  `waf_high_entropy_total`, `waf_requests_last_minute`, `waf_rules_total`,
  `waf_categories_total`, `waf_categories_disabled`, `waf_block_threshold`,
  `waf_heuristics_enabled`, `waf_safe_cache_hits_total`,
  `waf_safe_cache_size`. No rule names, destinations, or User-Agents. Leak
  surface ≤ existing `/health`.
- New tests: `TestValidateJWTRejectsRefreshToken`,
  `TestDNSDetectHandlers_Detect_RejectsPublicSubnet`, regression cases for
  `isLANHost` covering CGNAT and bracketed IPv6.

### Changed

- **Backend `extractIP`** now uses stdlib `net.IP.IsPrivate / IsLoopback`
  instead of a hand-maintained CIDR list; X-Forwarded-For trust boundary
  documented inline.
- **Backend blacklist import**: dedup cursor now surfaces query errors and
  checks `rows.Err()`; batch insert tracks per-statement failures and the
  response counters (`added` / `skipped`) reflect what actually landed in
  the DB.
- **`Makefile setup`** also creates `config/dnsmasq.d/` (without it the
  dns container hit a restart loop on first boot).

### Frontend

- **Dashboard reset blast radius**: `queryClient.invalidateQueries()` was
  invalidating every cached query (incl. settings/auth). Now scoped to
  the seven keys the reset actually touches.
- **Settings double-click guard**: synchronous `useRef` latch blocks the
  second `handleSave` call within the same tick (the `disabled` prop on
  the button only takes effect on the next render, allowing duplicate
  POSTs from a rapid double-click).
- **Settings race fixed**: wizard-status fetch in `App.tsx` now uses
  `AbortController` to defeat the StrictMode double-effect and the
  re-mount race where a stale `settings` response could overwrite a
  fresh one.
- **Blacklists post-unmount toasts fixed**: mutation `onSuccess` /
  `onError` callbacks check a `mountedRef` before touching state or
  firing toasts.
- **Recharts is now lazy-loaded**: extracted the dashboard chart cards
  into `components/dashboard/DashboardCharts.tsx`, lazy-imported with
  `React.lazy`. The `vendor-charts.js` chunk (~110 KB gzip) is no longer
  in the initial route bundle.
- **Login**: replaced the `localStorage.setItem` global monkey-patch
  with an exported `setAuthToken()` helper.
- **Accessibility**: `GlobalSearch` and `SetupWizard` modals gain
  `role="dialog"` + `aria-modal` + `aria-labelledby`; `ChangePassword`
  inputs gain `htmlFor`/`id` association, `aria-invalid`,
  `aria-describedby`, and live region for password rule feedback;
  spinner elements gain `role="status"` + sr-only "Loading…" text;
  `Blacklists` tabs now use `role="tablist"` / `role="tab"` /
  `role="tabpanel"` with proper `aria-selected` and roving tabindex;
  table headers in `Logs` and `Blacklists` gain `scope="col"`.

## [3.3.1] - 2026-04-08

### Fixed

- **Real cache statistics**: `GET /api/cache/statistics` now queries live Squid metrics via `squidclient mgr:info` (Docker exec) instead of returning hardcoded zeros
- **Cache clear works**: `POST /api/maintenance/clear-cache` uses `squid -k purge` via Docker exec instead of posting to a non-existent HTTP endpoint
- **Config generation no longer overridden**: `custom_squid.conf` auto-migrated to `custom_squid_extra.conf` (append-only); all cache/memory/performance settings from the UI are now applied
- **`aggressive_caching_enabled` toggle functional**: writes override-expire refresh patterns for static assets, packages, media files
- **`cache_bypass_domains` functional**: comma-separated domain list in Settings generates Squid ACL + `cache deny` rules
- **`enable_offline_mode` functional**: enables `offline_mode on` + aggressive stale serving
- **Duplicate refresh patterns removed**: single consistent set in generated squid.conf
- **Added `cachemgr_passwd`** directive so squidclient can access cache manager stats

### Added

- `ExecContainer` method in Docker client (full Docker API exec flow with stream mux header stripping)
- Settings handler writes toggle files + `cache_bypass_domains.txt` for Squid

## [3.3.0] - 2026-04-08

### Performance

- **SQLite WAL mode fix**: `modernc.org/sqlite` driver now correctly activates WAL mode (`_pragma=` syntax), eliminating `database is locked` errors
- **WebSocket/CORS origin fix**: IP-based access now works for WebSocket and CORS headers
- **DashboardSummary optimized**: 8 separate COUNT queries consolidated into single aggregate query
- **Bubble sort replaced**: `sort.Slice` in ShadowIT handler (O(n^2) to O(n log n))
- **CIDR networks pre-compiled**: rate limiter no longer parses 4 CIDR strings per request
- **Log tailer buffered**: `bufio.Scanner` replaces `io.ReadAll`, preventing unbounded memory usage
- **GDPR setting cached**: 30s TTL cache eliminates per-row database query
- **HTTP client pooling**: WAF/proxy clients reused instead of allocated per request
- **readAll optimized**: `bytes.Buffer` for efficient memory allocation
- **Import timestamp pre-formatted**: single format call instead of per-entry

### Frontend

- Reduced API polling: Dashboard 10s to 30s, ThreatIntel 15s to 30s, staleTime 10s to 60s
- Sidebar health check skips when tab is hidden, interval 15s to 30s

## [3.2.2] - 2026-04-07

### Added

- **Glass morphism UI**: Full design system overhaul: `backdrop-blur` glass surfaces, animated number counters (rAF with ease-out cubic), staggered card entrance animations, progress bar glow effects with color-matched `box-shadow`, frosted ⌘K search modal, ambient login glow, custom 4px themed scrollbars, and gradient typography across all pages
- **Sidebar active pill indicator**: Animated sliding bar with `transition-all duration-300` that follows the active nav item
- **Status panel redesign**: Sidebar footer rebuilt with concentric pulse ring indicator, hierarchical status text, version/runtime/update row, and deprioritized sign-out
- **`useAnimatedNumber` hook**: `requestAnimationFrame`-based counter interpolation with ease-out cubic, used on Dashboard, ThreatIntel, and Logs pages
- **Extra SSL/HTTPS Ports setting**: New `extra_ssl_ports` setting in Settings → Proxy Configuration for HTTPS CONNECT on non-standard ports (e.g. Proxmox 8006, Grafana 3000); validated and injected into Squid `SSL_ports` ACL at startup
- **Chart tooltip glass style**: All Recharts tooltips upgraded with `backdrop-filter: blur(12px)`, translucent borders, and `tabular-nums`
- **Page transitions**: `fade-in-up` entrance animation on route change via `key={location.pathname}` in Layout
- **Button micro-interactions**: `active:scale(0.97)` press effect and `translateX(2px)` row hover across all interactive elements

### Fixed

- **DNS crash-loop**: Fixed double `--conf-file` flag in entrypoint (second silently overwrote the first, dropping base config including `listen-address`, `bind-interfaces`, and `conf-dir` for blocklists). Now merges base + runtime into single `/tmp/dnsmasq.conf`
- **DNS memory exhaustion**: Increased container memory limit from 64M to 256M for large blocklists (600K+ domains); reduced `cache-size` from 100K to 10K to prevent memory pressure alongside address-based blocklists
- **DNS healthcheck timing**: Relaxed from `start_period: 3s, timeout: 2s, retries: 3` to `start_period: 15s, timeout: 5s, retries: 6` for reliable cold-start with large blocklists
- **Web container crash**: `mkdir /etc/nginx/ssl` failed on read-only filesystem; added tmpfs mounts for `/etc/nginx/ssl`, `/etc/nginx/conf.d`, `/var/www/certbot`
- **Web container permissions**: `chown("/var/cache/nginx/client_temp")` failed due to `cap_drop: ALL`; added `CHOWN`, `SETUID`, `SETGID`, `NET_BIND_SERVICE` capabilities required by nginx master process
- **Proxy healthcheck**: Replaced external `curl http://example.com` probe (DNS + network dependent, unreliable) with local `squidclient mgr:info` with `curl gstatic.com/generate_204` fallback; increased `start_period` to 30s and `retries` to 5

## [3.2.1] - 2026-04-07

### Fixed

- Settings save failure caused by key mismatches, stale closures, and missing Zod schema validation across frontend and backend
- Proxy GUI inaccessible when browser configured to use the proxy (port 8443 missing from SSL_ports, LAN destinations blocked by direct IP rules)
- Docker healthchecks failing due to missing tools in containers (replaced squidclient/wget with curl)
- SSRF to Docker internal containers via proxy ACL allowing 172.16.0.0/12 destinations (removed, restricted to 10.0.0.0/8 and 192.168.0.0/16)

### Security

- ReDoS protection: regex length capped at 1024 characters with client-side and server-side validation
- Country code injection blocked with strict two-letter alpha validation on geo-import
- crypto/rand failure now panics instead of falling back to a predictable math/rand token
- IP address validation uses net.ParseIP instead of trusting raw header values
- Custom WAF rules reject null bytes and enforce 512-character limit
- Clipboard API errors handled properly (non-HTTPS contexts)
- Unbounded analytics queries capped (file extensions, user agents, shadow IT)
- Docker compose: no-new-privileges, read-only root filesystem, cap_drop ALL, log rotation on all services
- Nginx rate limiting (20 req/s API, 5 req/min login), TLS cipher suite restricted to ECDHE-only

### Added

- Login failure alerting: failed authentication attempts broadcast via WebSocket and notification pipeline (webhook, Gotify, Telegram, ntfy)

### Performance

- SQLite: MaxOpenConns increased from 1 to 4 for concurrent WAL readers; PRAGMA cache_size 50 MB, mmap_size 512 MB, temp_store in memory; ANALYZE on startup
- SQLite indexes added on proxy_logs(unix_timestamp), proxy_logs(destination), audit_log(timestamp)
- WAF heuristic engine: consolidated five mutex lock/unlock cycles per request into one; capped client state map at 10K entries
- WAF rule matching: early threshold exit skips remaining tiers once score is met
- WAF DGA detection cached per domain (10K entries, 10-minute TTL)
- Shannon entropy calculation uses fixed-size array instead of map allocation
- WAF tar-pit delay moved to background goroutine (was blocking ICAP handler for 10 seconds)
- WAF ipBlockTracker capped at 10K IPs with amortized eviction (was O(n) full-map scan per block)
- WAF backend notification uses pooled HTTP client (was allocating a new client per call)
- Nginx: gzip compression on text types, HTTP/2, SSL session cache 50 MB, static asset caching with immutable headers
- DNS resolver: cache-size increased from 10K to 100K entries; negative caching enabled; TTL clamping 300s-3600s
- Squid: persistent connections, pipeline prefetch, aggressive refresh patterns for static assets, ICAP preview size 1K to 4K
- Frontend: Vite manual chunk splitting (react, recharts, tanstack-query); log filter memoized with useMemo

## [3.2.0] - 2026-04-04

### Security Hardening (18 improvements)

#### Critical Fixes
- **Plaintext password eliminated**: bcrypt is now the primary auth method; plaintext env-var fallback only used during first boot before DB seed completes
- **Sensitive tokens encrypted at rest**: Webhook URLs, Gotify/Telegram/ntfy tokens stored with AES-256-GCM in the database (new `internal/crypto` package)
- **JWT blacklist persisted**: Revoked tokens survive container restarts via new `jwt_blacklist` SQLite table with TTL-based cleanup
- **AdminPasswordHash loaded from DB**: Previously missing; the bcrypt hash is now loaded at startup so auth uses it correctly

#### New Security Infrastructure
- **Global rate limiting**: Token bucket per-IP middleware (20 req/s sustained, 60 burst) on all endpoints, not just login
- **Circuit breaker**: WAF service calls protected against cascading failures (3 failures → open 30s → half-open probe)
- **Notification retry**: Failed webhook/Telegram/Gotify/ntfy deliveries retry 3x with exponential backoff (1s, 2s, 4s)
- **WebSocket origin validation**: `CheckOrigin` now validates against CORS allowlist instead of accepting all origins
- **CSP tightened**: Removed `unsafe-eval` from script-src, `*` from connect-src → `script-src 'self'; connect-src 'self' ws: wss:`
- **Self-signed cert reduced**: Validity 10 years → 1 year for better security hygiene

#### Performance & Reliability
- **3 new SQLite indexes**: `idx_proxy_logs_ts_ip`, `idx_proxy_logs_ts_dest`, `idx_proxy_logs_status`. Accelerates analytics queries on large DBs
- **Query LIMIT clauses**: UserAgents (50), FileExtensions (50000) prevent unbounded result sets
- **Worker graceful shutdown**: All 4 background workers now accept `context.Context` and stop cleanly on SIGTERM
- **pprof endpoint**: `/debug/pprof/*` routes (auth-protected) for production CPU/memory profiling

#### CI/CD Improvements
- **Backend unit tests in CI**: New job with race detector and 60% coverage threshold
- **gosec security scanning**: Automated vulnerability scanning for both backend-go and waf-go
- **npm audit**: Frontend dependency audit (high severity) in CI pipeline

### Added
- `backend-go/internal/crypto/`: AES-256-GCM encryption package with tests
- `backend-go/internal/middleware/ratelimit.go`: Per-IP token bucket rate limiter
- `backend-go/internal/middleware/circuitbreaker.go`: Circuit breaker (closed/open/half-open)
- `PLAN.md`: Comprehensive project analysis and action plan

### Changed
- `auth.go`: bcrypt-first password verification, JWT blacklist uses SHA-256 hashed keys
- `main.go`: Worker context propagation, pprof routes, WS origin check, DB hash loading
- `settings.go`: Transparent encrypt-on-write / decrypt-on-read for sensitive settings
- `security.go`: Notification retry with backoff, encrypted settings decryption
- `analytics.go`: Circuit breaker on WAF calls, LIMIT on queries
- `ci.yml`: 3 new jobs (backend tests, gosec, npm audit)
- `docker-entrypoint.sh`: Cert validity 3650 → 365 days
- `nginx.conf.template`: CSP aligned with backend middleware

## [3.0.0] - 2026-03-28

### Added: 17 New Features
- **Setup Wizard**: 3-step first-login onboarding (environment → devices → strictness)
- **6 Presets**: Basic, Family, Standard, Paranoid, DevOps, Kiosk
- **Security Packs**: 21 toggleable WAF categories via API
- **Client Setup Export**: PAC file + per-OS instructions (Win/Mac/Linux/iOS/Android)
- **Kiosk Mode**: Whitelist-only preset for public terminals
- **DoH Blocker**: Blocks 14 DNS-over-HTTPS providers
- **GDPR IP Masking**: Anonymize last IP octet in logs
- **Update Notifier**: Checks GitHub releases every 6h, badge in sidebar
- **Regex Playground**: Test WAF rules against real traffic before deploying
- **WPAD Auto-Discovery**: Browsers auto-detect proxy via wpad.dat
- **Pi-hole/AdGuard Detect**: Scans LAN for existing DNS providers
- **ntfy.sh Notifications**: Self-hosted push notification provider
- **Let's Encrypt**: Auto-HTTPS with certbot (optional, fallback to self-signed)
- **One-Click Cloud Deploy**: install.sh + cloud-init.yaml for any VPS
- **Squid CVE Alert**: Detects known vulnerabilities in Squid version
- **API Documentation**: GET /api/docs, 60+ endpoints with descriptions
- **Multi-Arch ARM64**: GitHub Actions builds for linux/amd64 + linux/arm64

### Changed
- Go backend is now the default (no overlay needed)
- Removed legacy Python backend directory
- CI updated: Go build + WAF tests replace Python lint
- Docker Compose simplified: `docker compose up -d` uses Go backend
- Memory limit 768M → 128M (Go uses ~20MB)
- HTTPS on ports 443/8443, HTTP redirect on 80/8011

### Security
- All Dependabot vulnerabilities resolved
- Proper IP validation (rejects 999.999.999.999)
- Domain validation per RFC 1035
- TypeScript typed interfaces (replaced Record<string,string>)
- Settings compact toggle grid (consistent UI)

## [2.2.1] - 2026-03-28

### Fixed
- Removed legacy Python backend (3,545 lines deleted)
- Go backend as default in docker-compose.yml
- Record<string,string> → typed interfaces
- IP validation: octets 0-255, CIDR 0-32
- Domain validation: RFC 1035
- Memory limit 768M → 128M

## [2.0.0] - 2026-03-27

### Added
- Complete Go backend port (3,551 LOC, 16MB binary)
- 27 security audit fixes across 5 rounds
- 104-check E2E test suite
- HTTPS with self-signed TLS auto-generated
- Logout button, change password form
- Compact Settings UI with toggle grids

### Changed
- Python/FastAPI replaced by Go (chi, zerolog, modernc/sqlite)
- Backend memory: 150MB → 20MB
- P50 latency: 180ms → 107ms

## [1.8.0] - 2026-03-27

### Added
- Version badge (v1.8.0) in sidebar footer
- Web (nginx) container healthcheck
- Intelligence & Analytics API endpoints documented in README

### Fixed
- **50+ DB connection leaks** across all 9 backend routers (try/finally)
- All bare `except` clauses now log errors properly
- Large blacklist import: streaming download + batch insert (2.6M domains supported)
- Backend memory limit 512M → 768M for large imports
- Search box moved from fixed overlay to sidebar (no more button overlap)
- Blacklist naming: "Fabrizio Salmi" → "Aggregated Blacklist (Ads+Trackers+Malware)"

### Security
- SQL injection fix in database_routes.py (parameterized table names)
- JWT secret stable across container restarts
- Credentials stripped from debug logs
- Database indexes on source_ip, status, timestamp
- Unbounded query limits clamped
- 0 Dependabot vulnerabilities

### Improved
- Zero TypeScript `any` types in entire codebase
- All API responses properly typed with interfaces

## [1.7.1] - 2026-03-27

### Added
- **Threat Intel Dashboard**: Shadow IT detector (35+ SaaS services categorized), file type distribution, service type breakdown, domain cloud
- **Global Search (⌘K)**: Search across logs, blacklists, pages from anywhere
- **Keyboard Shortcuts**: 1-5 for page navigation, Escape to close modals
- **Asset Tags**: Click any IP to assign a human-readable name
- **Cache Efficiency Gauge**: Squid cache hit rate on Dashboard
- 4 analytics API endpoints: shadow-it, file-extensions, user-agents, top-domains
- **Protocol Hardening**: Method whitelisting, Via/XFF stripping, HSTS injection, max header size
- **Reset Counters**: Clear WAF stats, dashboard, and logs independently
- Auto-refresh blocklists after import
- LAN bypass for proxy self-access

### Fixed
- WebSocket Live Stream works through proxy (CONNECT to LAN)
- Method blocking ACL position in Squid config
- Volume permissions via gosu entrypoint

## [1.4.0] - 2026-03-26

### Added
- WAF expanded to 171 rules across 21 categories (was 78/11) with 10 new categories: CLOUD_SECRETS, SENSITIVE_FILES, WEBSHELL_C2, CRYPTO_TUNNEL, DATA_EXFIL, POST_EXPLOIT, JAVA_DESER, PROTOCOL_ANOMALY, FINANCIAL_DATA, RANSOMWARE
- WAF traffic intelligence: Shannon entropy calculator, per-request feature extraction, JSONL profiling (training data for future ML anomaly detection)
- WAF /stats endpoint with real-time metrics: req/min, avg entropy, high entropy count, top destinations, top blocked categories
- Backend /api/waf/stats proxy endpoint for UI integration
- Dashboard "WAF Intelligence" card showing live WAF metrics
- RESPMOD body inspection for reflected XSS and secret leaks in responses
- BENCHMARKS.md with reproducible security and performance test results

### Changed
- WAF Go codebase modularized into 5 files: main.go, rules.go, entropy.go, stats.go, normalize.go
- React Query migration: all 4 pages (Dashboard, Blacklists, Logs, Settings) now use @tanstack/react-query
- Auth tokens moved from sessionStorage to localStorage (survives new tabs)

### Fixed
- CSP policy: added unsafe-eval (Recharts), ws:/wss: (WebSocket connections)
- crypto.randomUUID fallback for non-secure HTTP contexts
- Recharts ResponsiveContainer minWidth/minHeight to prevent -1 dimension warnings
- Read-only database error on index creation during startup

### Security
- Fixed 7 dependency vulnerabilities: PyJWT 2.9->2.12.1, python-multipart 0.0.20->0.0.22, requests 2.32.4->2.33.0, picomatch (npm audit fix)
- WAF benchmark: 100% attack detection (23/23), 0% false positives (5/5)

## [1.3.0] - 2026-03-26

### Added
- WAF request body inspection: Go ICAP server now scans POST/PUT payloads (up to 1MB) for SQL injection, XSS, command injection, and other attack patterns
- WAF HTTP health endpoint on port 8080 with Docker healthcheck integration
- Backend modular architecture: main.py split into config, auth, database, models, websocket, and 8 API routers
- Automatic log retention background task (configurable via `log_retention_days` setting, default 30 days)
- Database index on `proxy_logs(timestamp)` for faster queries
- CI pipeline: added `lint-backend` (ruff) and `docker-build` verification jobs
- React Query (`@tanstack/react-query`) provider for future data fetching improvements

### Fixed
- DB schema mismatch: `proxy_logs` table now correctly declares `source_ip` and `unix_timestamp` columns matching actual INSERT usage
- Removed per-log-line `ALTER TABLE` hack that ran on every log entry parsed
- Password no longer re-hashed with bcrypt on every container restart (only when password actually changes)
- Removed duplicate `LoginRequest` model and legacy `/api/login` endpoint (dead code)
- Exception handlers restored to `except Exception` for catch-all safety (previous narrowing to `RuntimeError, ValueError, OSError` missed critical exception types)

### Changed
- WAF credentials: removed hardcoded `admin/admin` fallback; missing env vars now skip notification with a log warning
- Auth token storage migrated from `sessionStorage` to `localStorage` (tokens survive new browser tabs)
- Proxy `startup.sh` consolidated from 456 to 200 lines: deduplicated IP blocking rules into single `ensure_ip_blocking_rules()` function
- Proxy service now depends on WAF healthcheck (`service_healthy`) instead of simple service start
- WAF env vars (`BASIC_AUTH_USERNAME`, `BASIC_AUTH_PASSWORD`) passed through docker-compose

### Security
- WAF now inspects both URL and request body, closing a gap where POST-based attacks were invisible
- Removed insecure credential defaults from WAF notification system

## [1.2.0] - 2026-03-25

### Added
- High-performance Go ICAP WAF server replacing the legacy Python implementation, eliminating GIL bottlenecks and solving memory leak issues
- Strict client-side Zod validation in the React Settings page preventing malformed configurations
- Idempotency-Key header support for configuration mutation endpoints (`/api/settings`, `/api/maintenance/reload-config`, `/api/maintenance/clear-cache`) to prevent duplicate operations

### Changed
- Replaced broad `except Exception as e` blocks in backend Python scripts with specific exception handling (e.g. `sqlite3.Error`, `requests.exceptions.RequestException`, `OSError`)
- Migrated backend unit tests from Flask conventions to `fastapi.testclient.TestClient`

## [0.14.2] - 2026-03-25

### Added
- Playwright end-to-end test suite: 59 tests across auth, API, and all UI pages; runs in Docker via `docker-compose.test.yml`
- Bulk Add panel in Blacklists: paste multiple IPs or domains (one per line) via textarea, processed by `/api/blacklists/import`
- Proxy address copy banner on the Dashboard showing `host:3128` with a one-click copy button
- Configurable WebSocket backend port via `VITE_WS_BACKEND_PORT` build env or `window.__WS_BACKEND_PORT__` runtime override (default: 5001)

### Changed
- UI proxy layer replaced with Nginx serving compiled React static assets; JWT stored in `sessionStorage`, sent as `Authorization: Bearer` on all API calls
- Settings backup calls `GET /api/database/export`; removed the non-functional restore-config handler
- Backend API port 5001 now binds on all interfaces (required for browser WebSocket connections from LAN); firewall recommendation documented in `.env.example`
- `PROXY_CONTAINER_NAME` default corrected to `secure-proxy-manager-proxy` to match `container_name` in `docker-compose.yml`
- Removed `FLASK_ENV` environment variable (unused after UI proxy refactor)
- `.env.example` ships with empty credentials; services refuse to start if `BASIC_AUTH_USERNAME`/`BASIC_AUTH_PASSWORD` are unset or set to `admin`

### Fixed
- Blacklist entries not appearing after add: `useApi` hook returns the unwrapped array; component was double-unwrapping via `.data` property
- 401 interceptor reloading the page on wrong-password during login (should only reload on session expiry)
- GeoIP import URL and User-Agent header
- Geo-block multi-country support (TypeScript build error)
- Malwaredomains.com URL replaced with URLhaus (upstream offline)
- Import timeouts raised for large blocklist URLs

## [0.14.1] - 2026-03-25

### Added
- IP whitelist UI and backend CRUD (`/api/ip-whitelist`): IPs and CIDR networks that bypass Squid's direct-IP block rule
- Popular Lists one-click import for IP and domain blocklists (Firehol Level 1, Spamhaus DROP, Emerging Threats, StevenBlack, URLhaus, Phishing Army)
- Real-time log summary stat cards on the Logs page (total, success, blocked, error counts)
- VitePress documentation site deployed to GitHub Pages
- API end-to-end test suite (`tests/e2e_test.py`) configurable via env vars for CI

### Changed
- Squid `http_access allow ip_whitelist` rule now precedes `http_access deny direct_ip_*`
- `init.sh` warns on empty or `admin` credentials and exits before starting services

### Fixed
- Historical logs not persisting after page navigation
- Dashboard stat fields aligned to actual API response keys
- Blacklists page field names aligned to API response (`ip`, `added_date`)
- Settings page initialization converts the API array format to a key/value map
- Sidebar health indicator polls `/health` for real connected/disconnected state
- SQLi parameter binding, SSRF protection on import URLs, WAF memory leak, thread pool DoS protection, Squid de-escalated from root

## [0.14.0] - 2026-03-25

### Changed
- Complete backend rewrite from Flask to FastAPI with Uvicorn and SQLite WAL mode
- Frontend rewritten from Bootstrap/Jinja2 to React 18 + Vite + TypeScript + Tailwind CSS
- UI proxy layer (Flask) now only serves static React assets and reverse-proxies API/WebSocket traffic
- README project structure, API paths, env vars, and acknowledgements updated to match actual code

### Added
- WebSocket log streaming with one-time token authentication (`/api/ws-token` + `/api/ws/logs`)
- IP whitelist management UI and backend (`/api/ip-whitelist` CRUD): bypass direct-IP block for trusted LAN IPs
- Geo-based IP blocklist import (`/api/blacklists/import-geo`)
- PDF analytics report export (`/api/analytics/report/pdf`)
- SIEM syslog forwarding with JSON formatter
- CORS origin restriction via `CORS_ALLOWED_ORIGINS` env var
- Rate limiting on authentication (5 attempts per 5 minutes, per IP)
- Real traffic timeline endpoint (`/api/logs/timeline`) powering the 24h dashboard chart
- Security score endpoint (`/api/security/score`)
- End-to-end API test suite (`tests/e2e_test.py`) configurable via env vars

### Fixed
- Squid `http_access allow ip_whitelist` rule now correctly precedes `http_access deny direct_ip_*` rules so whitelisted destination IPs are not blocked by the direct-IP block
- Dashboard stat fields aligned to actual API response keys (`total_count`, `blocked_count`, `ip_blocks_count`)
- Blacklists page field names aligned to API response (`ip`, `added_date` instead of `ip_address`, `created_at`)
- Settings page initialization now correctly converts the API's array format to a key/value map
- Sidebar API health indicator now polls `/health` and shows real connected/disconnected state
- Backend API port bound to `127.0.0.1:5001` only: no external exposure

### Security
- SSRF protection on import URLs using `ipaddress` module (blocks all private, loopback, link-local, reserved ranges)
- Database export redacts sensitive settings (tokens, webhook URLs, SIEM credentials)
- WebSocket endpoint requires a single-use token fetched through the authenticated HTTP proxy
- `cache/statistics` endpoint no longer returns fabricated numbers; returns `simulated: true` when Squid mgr interface is unavailable
- Replaced `admin:admin` defaults in all README curl examples with `YOUR_USER:YOUR_PASS` placeholders

## [1.0.0] - 2024-11-15

### Added
- Initial release of Secure Proxy Manager
- Squid-based proxy engine with advanced caching
- Flask-based backend API for proxy management
- Modern Bootstrap 5 web UI
- IP and domain blacklisting with CIDR and wildcard support
- Blacklist import functionality (URL and direct content)
- Support for multiple file formats (plain text, JSON)
- Real-time traffic monitoring and analytics
- Security scoring and assessment
- Rate limiting protection
- HTTPS filtering with SSL certificate management
- Comprehensive logging and analysis
- Configuration backup and restore
- Health check endpoints
- Docker containerization with docker-compose
- Role-based access control
- API documentation endpoint
- End-to-end testing suite

### Security
- Basic authentication for API endpoints
- Rate limiting to prevent brute force attacks
- Security headers on all responses
- SSL/TLS certificate validation
- Configurable content policies

## Version History Notes

### How to Use This Changelog

- **Added** - New features
- **Changed** - Changes in existing functionality
- **Deprecated** - Soon-to-be removed features
- **Removed** - Removed features
- **Fixed** - Bug fixes
- **Security** - Security-related changes

### Contributing

When contributing, please update this changelog with your changes under the `[Unreleased]` section.
Follow the format above and be concise but descriptive.

[0.14.2]: https://github.com/fabriziosalmi/secure-proxy-manager/releases/tag/v0.14.2
[0.14.1]: https://github.com/fabriziosalmi/secure-proxy-manager/releases/tag/v0.14.1
[0.14.0]: https://github.com/fabriziosalmi/secure-proxy-manager/releases/tag/v0.14.0
[1.0.0]: https://github.com/fabriziosalmi/secure-proxy-manager/releases/tag/v1.0.0
