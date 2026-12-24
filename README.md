# proxy-gateway

A fail-closed egress proxy for containers sharing one docker network, with a
built-in graphical management panel.

It harvests free V2Ray/Xray configs from subscriptions, tests each one with a
real HTTP request, keeps the fastest working ones, and runs them behind a
single SOCKS5/HTTP endpoint. Other containers point at it by name and never
learn where the traffic actually leaves from.

```
container A ─┐                      ┌─► sing-box ─► vless/vmess/trojan/ss,
container B ─┼─► :8080 / :1080 ─► [auto] ─┤              hysteria2, tuic
container C ─┘                      └─► xray ─────► the rest (xhttp,
                                                    splithttp, kcp, tcp+http)
```

Two cores, one endpoint. Xray listens on loopback only; sing-box reaches it as
one more outbound in the same `urltest` group, so callers still see a single
proxy and `urltest` still picks whichever path is fastest.

The overlap is real and worth stating rather than implying otherwise. The
cores are not a 50/50 split: Xray adds `xhttp`/`splithttp`/`kcp`/`tcp+http`
and VLESS Encryption that sing-box refuses; sing-box adds `hysteria2`/`tuic`
and plaintext VLESS on public addresses that Xray refuses. Xray carries only
links it can render — an unsupported transport is filtered out per link
instead of failing the whole Xray pool.

## Why it is safe to point real traffic at

**Fail-closed.** `route.final` is `block`, and a `direct` outbound is never
emitted. If every config dies, requests fail — they do not quietly fall back
to the host's own uplink and expose the server's IP. Same rule in Xray's
dialect: no `freedom` outbound anywhere, an explicit `blackhole` catch-all rule
for unmatched traffic, and a `blackhole` when the pool is empty. Both are
asserted by tests, not by a comment.

**A refresh cannot empty a working pool.** A new config is written to a staged
path, validated by the core that will run it (`sing-box check` / `xray run
-test`), and only then moved into place. Before a cycle runs, the previous
config bytes are snapshotted; if the restarted core fails to stay up, those
bytes are restored and the core is restarted on them. A dead subscription, a
bad harvest or a malformed config all leave the previous one running untouched.
The two cores' swaps are independent: a bad Xray file does not cost the
sing-box pool.

**Untrusted link hygiene.** Feeds are public and anyone can inject a link.
The tester refuses private/loopback/link-local/metadata targets (including
hostnames that resolve to them), so a harvested config cannot be used as an
internal port scanner or SSRF primitive. A config counts as working only when
`test_url` answers with a 2xx response without following redirects.

**Cloudflare clean-IP rescue** (inspired by
[SenPaiScanner](https://github.com/MatinSenPai/SenPaiScanner), MIT). Many feed
entries are Cloudflare Workers configs whose server address is a dead or
filtered Cloudflare edge IP, while the SNI/Host still names a working worker.
When `cf_rescue` is on, a failed TLS worker config (`vless`/`vmess`/`trojan` on
a Cloudflare IP or a `.workers.dev`/`.pages.dev` name) is retried with its
server address swapped for a live Cloudflare edge discovered from Cloudflare's
published IPv4 ranges (TLS + HTTP `/cdn-cgi/trace`, latency-ranked, top
`cf_keep` cached on the state volume). SNI, Host, path and transport are kept
untouched; the port is kept when it is a Cloudflare HTTPS port, otherwise 443.
Rescued configs get a deterministic `<scheme>-cf-<hash>` tag and show a `CF-IP`
badge in the panel.

## Test memory, per-user results and location

**The server remembers what it tested** (`server_tests` in `status.json`):

- Before full tests, the server runs a cheap TCP reachability precheck over
  every non-blacklisted harvested link (bounded concurrency, SSRF-guarded and
  pinned to the validated public address; UDP-only transports are skipped).
  A link that fails is marked `dead` with a `tcp precheck:` error and is
  permanently removed from both server testing and local review lists.
- A config that fails its server-side test **once** (precheck or full test)
  is marked `dead`, removed from the pool candidate list, and never tested or
  listed again.
- A config that passes stays cached as `ok` (with latency/exit country) and is
  reused for `retest_ok_minutes` (default 180 min) without re-testing. Only
  unseen links and expired-`ok` links consume the `max_test` budget; dead tags
  are skipped. Once the harvest is exhausted a cycle mostly tests just the due
  `ok` configs (or none at all — the running cores are left untouched).
- Every real test updates the ledger; an expired cached config that fails is
  marked dead and drops out of the next published config.

**Each local user/device has its own memory per operator/network.**
`/api/local/candidates` takes `client=<device>&network=<operator>` (the agent
and the Windows GUI send both; the CLI asks interactively when `--network` is
omitted). Networks are asked at test time because one laptop switches between
Wi-Fi, Irancell, MCI and other connections:

- Supported operators: `wifi` (Wi-Fi), `irancell` (ایرانسل), `mci` (همراه اول),
  `other`/custom ASCII name; Persian aliases are accepted. The server itself
  is a single profile on its own main IP (`server_tests`).
- Memory is keyed by `(device, network)` — e.g. `laptop-a::wifi` and
  `laptop-a::mci` are separate profiles. A config dead on Wi-Fi is skipped
  for that profile only and is still tested on Irancell/MCI.
- For that profile, a config that failed once is removed from future candidate
  lists; a config that passed is cached and not re-tested until
  `retest_ok_minutes`; expired good configs are retried first.
- Server-dead configs (including TCP-precheck failures) are **excluded** from
  `/api/local/candidates` and `/api/local/retest_candidates`, so dead servers
  are never handed to the laptop/phone probes. Clean-IP variants of a dead
  Cloudflare-fronted base remain available because they use a different edge
  IP; the dead base tag itself is hidden.
- `&force=1` (agent `--force` / `--tag`) bypasses the profile memory for an
  explicit retest.
- Results remain separated per profile in the panel (`local_clients`, shown as
  device • operator) and each profile's exports only include that profile's
  working configs.

## User accounts, unique usernames and cross-device sync

The local-probe profile key is the **username** (`<username>::<network>`), so
both guest and registered identities live in the same per-profile result
storage. Accounts are persisted in SQLite (`state.db`) in three additional
tables alongside the existing local result tables:

- `users` — display username, unique case-folded `username_key` (Unicode
  usernames such as Persian are accepted), PBKDF2-HMAC-SHA256 password hash +
  random salt + iterations, `is_registered` flag (0 = guest, 1 = password set),
  and `guest_token_hash` (hash of the guest ownership token).
- `user_devices` — one row per `(user_id, device_id)` with device name,
  last-seen time and last network; results also carry `device_id`/`device_name`
  metadata so the panel can show which machine tested each config.
- `user_sessions` — SHA-256 hashes of random bearer tokens (never plaintext)
  with expiry (30 days); tokens are revoked on logout/expiry.

**Guest mode is the default.** Every installation gets a generated default
username (`user-xxxxxx`, stored in `<data_dir>/identity.json`) and can use the
system without any password. When a guest is created the server returns a
random **guest token** (stored in `identity.json`, only its SHA-256 hash is
kept in SQLite); renaming a guest or upgrading it to a registered account
requires that token, so the public probe token alone cannot claim or rename
someone else's guest profile. The username can be changed from the Windows GUI
(`تغییر نام کاربری`) or CLI; the server validates it against the database so a
duplicate username is rejected (HTTP 409, case-insensitive) and migrates the
old profile's results and proxy results to the new username.

**Registering a password enables sync.** Setting a password on the default
username upgrades that guest row in place (`is_registered=1`) and keeps its
existing results. Setting `--account-password` / entering a password in the
GUI turns the username into an account; logging in with the same username and
password on a phone or another PC registers that device and accesses the same
`<username>::<network>` profiles, so successful configs, cached/dead memory and
exports are shared across devices. The phone-facing page is
`/local-client/account/` (linked from `/local-client/`): login/register, device
list/rename, synced successful-config table, network filter and base64/plain
exports. `GET /api/users` (panel admin only) lists users, devices and counts.

| API (`/api/local/account/...`) | Auth | Purpose |
|---|---|---|
| `GET available?username=` | probe token/admin | DB uniqueness check |
| `POST guest` | probe token/admin | ensure unique guest identity `{username, device_id, device_name, network}`; returns `guest_token` when first bound |
| `POST guest/rename` | probe token/admin + guest token | rename a guest username (409 on collision, migrates profiles) |
| `POST register` | probe token/admin (+ guest token to upgrade an existing guest) | upgrade/create registered account `{username, password, device_id, device_name, network}` → session token |
| `POST login` | probe token/admin | verify password, add device → session token (rate limited) |
| `POST logout` | user token | revoke current session |
| `GET me`, `GET devices` | user token | account + device list |
| `GET results`, `GET export`, `GET export-items` | user token | all synced profiles across devices/networks |
| `POST rename`, `POST password` | user token | change username (migrates profiles) / password |
| `POST device`, `POST device/rename`, `POST device/remove` | user token | add/rename/remove device metadata |

App/CLI requests send the session token as `X-User-Token` (or
`Authorization: Bearer …`) and the guest ownership token as `X-Guest-Token`
(also accepted in the JSON body). Registered usernames are protected: the
public probe token alone cannot read, export, overwrite, list or pick by
default any registered local or Telegram-proxy profile (`401`); the Windows
GUI, `local_probe.py`, the public account page and the proxy mode attach the
session token automatically. Login/register/guest creation are rate limited
per client IP and username, PBKDF2 runs outside the state lock, password
changes revoke all other sessions, and guest/proxy renames migrate profiles.
Passwords are never stored in GUI settings or the identity file; only the
revocable session token is kept in the local `identity.json` so a device stays
logged in. CLI:

```bash
# default guest identity (auto-generated username from identity.json)
python local_probe.py --server https://<domain>/proxgate --token <probe-token> --network wifi
# register the default username once, then log in from any other device
python local_probe.py --server https://<domain>/proxgate --token <probe-token> \
  --network wifi --register --account-password 'my-secret-pass'
# another PC/phone: same username + password, existing account
python local_probe.py --server https://<domain>/proxgate --token <probe-token> \
  --network irancell --username user-abc123 --account-password 'my-secret-pass'
```

**Location classification (exit IP):** the server's tester makes a best-effort
Cloudflare `/cdn-cgi/trace` request through each passing config's tunnel and
records the exit country code (`loc`) and colo. Local probe results already
record the same country. `proxgate/geo.py` maps ISO country codes to
continents offline; the panel shows flag + localized country name + region
(Asia/Europe/North America/South America/Africa/Oceania) on every pool and
local-result row, plus a region summary. Local exports can be filtered by
`region=` or `country=` (e.g. `connected-europe.txt`, `connected-asia.txt`)
and the panel shows a copy/download card per region.

## Deploy

```bash
./deploy.sh <ssh-alias> [--root-alias <alias>] [--public-url https://<your-domain>/proxgate]
# or locally: docker compose -p proxy-gateway up -d --build
docker ps --filter name=proxy-gateway      # expect (healthy)
```

`deploy.sh` uploads the working tree to `$HOME/proxy-gateway` on the SSH host,
creates `PROXGATE_PANEL_PASSWORD` / `PROXGATE_PROBE_TOKEN` in the remote `.env`
on first run (chmod 600), seeds `PROXGATE_PUBLIC_URL` only when `--public-url`
or the environment supplies it, builds/recreates the container and uploads the
`dist/` artifacts into the state volume. No host name, domain or credential is
stored in the script. Without a `.env` password the gateway still runs, but the
panel is disabled and logs a warning.

The first cycle takes a few minutes: it harvests from three feeds (~1100
links) and tests 400 of them. The healthcheck does not ask "is a port open?" —
both listeners stay up even with an empty pool, so that would report healthy
while nothing can leave. It routes a real request through the gateway and
requires a 2xx answer, which means the container stays `unhealthy` until the
pool can actually carry traffic. It is stdlib-only (no heavy imports on a
throttled host) and reads the live `socks_port`/`test_url` from
`/var/lib/proxgate/health.json`, so panel settings cannot desync it.

The container runs read-only with `cap_drop: ALL`, `no-new-privileges`, a
non-root user, a 256 MiB memory cap and a 1.0 CPU cap.

### Resource profile (measured on a 1-vCPU test host)

The refresh cycle is built to be cheap rather than just fast:

- **Batched test cores** — up to 8 candidates share one sing-box/Xray process,
  each with its own loopback inbound and a route rule mapping it to its
  outbound. One cycle spawns ~50 core processes instead of ~400, and a batch
  whose config is rejected falls back to per-config tests only for that batch.
  400 tested / 407 total took ~110 s in the latest live cycle.
- **Lean Go processes** — test cores get `GOMAXPROCS=1`, `GOMEMLIMIT=32MiB`,
  `GOGC=50`; the long-lived serving cores get `GOMAXPROCS=2`.
- **Stdlib async probe** — no httpx client/SSL context per candidate: one
  shared SSL context, raw CONNECT + TLS + GET in asyncio. The Go cores' output
  is sent to `/dev/null` instead of unread pipes, and a timed-out core is
  killed immediately.
- **Shared Cloudflare SSL context** — the 48 edge probes reuse one context
  instead of loading the CA bundle 48 times per cycle.
- **Idle/panel cost** — the UI polls every 8 s and pauses while the tab is
  hidden; raw candidates are written as compact JSON; the Python process
  collects cycles explicitly.
- **Fresh-first, yield-weighted testing** — 75% of the server test budget goes
  to unseen links; proportional source quotas are multiplied by a smoothed
  per-source success rate and candidate selection is biased by per-scheme
  yield. Aggregated source/scheme yields are persisted in SQLite
  (`source_yield`) and shown in the panel's sources table (ok / tested / rate).
- **Ping-only migration & server-dead option** — legacy local records with
  `ok=true` but no completed payload sample are no longer treated as permanent
  dead tags: they become due for a real retest after the TTL. The local agent
  has `--include-server-dead` (and the panel API
  `include_server_dead=1`) to retest configs whose server-side TCP probe
  failed but may still work on this network.
- **Quality tier `good`** — beyond `connected`/`stable`: ≥1.0 Mbps, a second
  independent ≥256 KiB payload sample at ≥1.0 Mbps, all stability probes
  successful and latency jitter ≤500 ms. Exposed as the `good` panel/export
  category (`good.txt` / `good-sub.txt`) and the «کانفیگ خوب» goal in the
  Windows app. `stable`/`connected` view filters reject stale ping-only rows.
- **Laptop-side Cloudflare edge scan** — the local agent probes ~24 Cloudflare
  edge IPs directly from the user's network (Iran ISP), picks live edges by
  latency and builds up to 2 local clean-IP variants per Worker/Pages
  candidate (same SNI/Host/path, deterministic `-cf-` tags); variants are
  tested and exported alongside the server-side clean-IP variants.

Before → after on the live container: memory peak **370 MiB → 118 MiB**
(idle container ~147 → ~80 MiB, Python RSS 110 → ~67 MiB), CPU usage per cycle
**~12–21 s** with 0–5.5 s throttled under the 1.0-core cap (previously 42 s
throttled under the 1.5-core cap), threads peak 49, cycle time ~105–110 s.

## Management panel

The panel is a single embedded page (no external assets, Persian RTL UI) served
by `proxgate.panel` on port `8787` inside the container (published as `8790` on
host loopback by default). Put a TLS-terminating reverse proxy (for example
Caddy) in front of `https://<your-domain>/proxgate/`: the management UI is
behind HTTP Basic Auth and the public local-tester download page is
`https://<your-domain>/proxgate/local-client/`. Set `PROXGATE_PUBLIC_URL` to
that base URL so the panel, update manifest and public page show the correct
address; no domain is hard-coded in this repository. The SSH tunnel remains
available as an alternative:

```bash
ssh -N -L 8790:127.0.0.1:8790 <your-host>
# then open http://127.0.0.1:8790/
# user: PROXGATE_PANEL_USER (default admin)
# pass: PROXGATE_PANEL_PASSWORD (in the remote project .env)
```

Environment variables:

| variable | default | meaning |
|---|---|---|
| `PROXGATE_PANEL_PASSWORD` | (empty = panel off) | HTTP Basic Auth password |
| `PROXGATE_PANEL_USER` | `admin` | HTTP Basic Auth username |
| `PROXGATE_PANEL_PORT` | `8787` | panel port inside container |
| `PROXGATE_PANEL_HOST` | `0.0.0.0` | panel bind address inside container |
| `PROXGATE_PANEL_HOST_PORT` | `8790` | host loopback port published by compose |
| `PROXGATE_PROBE_TOKEN` | (empty = disabled) | token shared with other users for `/api/local/*` only (`X-Probe-Token`) |
| `PROXGATE_PUBLIC_URL` | (empty = derived from the request) | public base URL shown in the panel and public download page for sharing |

What it does:

- **Mode bar** — a top switch toggles between **«جستجوی VPN / کانفیگ‌ها»**
  (the existing config pool/local tests) and **«جستجوی پراکسی تلگرام»**
  (Telegram MTProto proxy catalog): search, status/kind/secret/source filters,
  server and local test badges, copy `tg://` or open/copy `t.me`, refresh and
  healthy-list export (plain `.txt`, `tg://` or `t.me` format).
- **Overview** — service/core status, pool sizes, listener ports, last cycle
  (active tests / cached / new dead / sources / publish / swap), next refresh
  countdown, source health, server test-memory card (ok / dead / total), local
  summary, cycle errors.
- **Pool** — every published config in both cores by tag, protocol,
  `server:port`, **location (flag + localized country + region)**, transport,
  TLS and latency (rescued configs carry a `CF-IP` badge), region summary
  chips; discovered clean Cloudflare edge IPs with colo/latency; blacklist /
  unblacklist a tag. Blacklisted tags are skipped by the next cycle's sampler.
- **Settings & sources** — edit `max_test`, `max_proxies`, `concurrency`,
  `timeout_s`, `refresh_minutes`, `retest_ok_minutes`, ports and `test_url`,
  toggle Cloudflare rescue and its `cf_probe_count`/`cf_keep`/`max_rescue`,
  and add/remove subscription sources. Values are validated server-side
  before the config is written atomically; changes apply on the next cycle
  (or immediately with Refresh).
- **History** — the last 50 cycles persisted on the state volume.
- **Logs** — the last 300 lines from an in-memory ring buffer (core stderr is
  still in `docker logs`).
- **Actions** — Refresh now, restart cores, test egress (a real request
  through the live HTTP inbound).

The panel writes `sources.yaml` and `state.db` (SQLite WAL database: history,
pool metadata, blacklist, source reports, local-probe results, users/devices/
sessions) to the state volume, and `health.json` and `bin/` (cached sing-box
binary for local agents); legacy `status.json`/`candidates.json` are migrated.
Credentials are not exposed in the status JSON that the UI polls.

All state-changing POST endpoints require the `X-Requested-With:
proxgate-panel` header (the UI sends it), and all routes require Basic Auth,
except `/local-client/*` (public download page/executable and the public
account/sync page `/local-client/account/`) and `/api/local/*` which also
accept the `X-Probe-Token` header (a probe-only token that cannot read or
change panel settings, and cannot access registered users' profiles without
that account's session token). Every GET route also answers `HEAD` with the
same status and headers (including `Content-Length`, `Content-Type` and
`Content-Disposition`) but no body, so download managers and link checkers can
inspect the page and installers cheaply. The public `/local-client/` page uses
the bundled Vazirmatn font and shield logo (`/local-client/fonts/Vazirmatn-Variable.woff2`,
`/local-client/logo.png`, `/local-client/favicon.ico`, served from the image's
`/app/assets` copied by the `Dockerfile`; `deploy.sh` ships `assets/` with the
build context).

## Telegram MTProto proxy search (پراکسی تلگرام)

Alongside VPN/Xray configs the gateway collects, probes and serves free public
Telegram MTProto proxies. Both the admin panel and ProxGate Local have a top
segmented switch — **«جستجوی VPN / کانفیگ‌ها» ↔ «جستجوی پراکسی تلگرام»** — so
the same client can search either mode without mixing VPN and proxy state.
Proxy refresh runs independently of the fail-closed VPN pool and never touches
the sing-box/Xray cores. Each proxy gets a real end-to-end MTProto test
(FakeTLS secret HMAC + Telegram `req_pq_multi`/`resPQ` nonce verification) and a
**SPEED TEST** timing: TCP connect, TLS/obfuscated handshake, Telegram
round-trip and total time-to-Telegram-reply (`speed_ms`, lower is faster).

The admin proxy workspace is split into four sub-tabs like the VPN side:
**نمای کلی و منابع** (summary cards, source health table, refresh/speed-test
status), **لیست پراکسی‌ها** (search, status/secret/source filters, speed sort,
server + local proof badges), **تست لوکال و خروجی‌ها** (per-profile local
results, local search/filter, export scope cards) and **تنظیمات و منابع
پراکسی** (all proxy config keys plus a `proxy_sources` editor saved through
the validated `/api/config`). «⚡ SPEED TEST» re-probes the existing catalog
without re-fetching feeds.

### Sources wired by default

Curated from active, auto-updated public GitHub feeds (research checked
2026-12-17; counts move as the feeds update — a live full-probe run of these
five feeds on 2026-12-18 produced **2,831 unique MTProto links**, of which
2,772 passed TCP, **2,353 were confirmed end-to-end by Telegram** (`resPQ`
nonce echo), with average SPEED TEST 716.8 ms and fastest 154.4 ms in 26.4 s
at concurrency 128):

| source | URL | format | verified flag / notes |
|---|---|---|---|
| `0xradikal-verified` | `0xRadikal/Free-Telegram-Proxy` → `verified/proxies.json` | `0xradikal-json` | real relay checks every ~15 min; rich country/ASN/RTT/uptime/tier metadata |
| `solispirit-verified` | `SoliSpirit/mtproto` → `verified.txt` | text | TDLib-checked list (~12 h) |
| `tgmtproxy` | `tgmtproxy/telegram-mtproto-proxy-list` → `proxies.txt` | text | hourly alive list (~900) |
| `argh94-mtproto` | `Argh94/Proxy-List` → `MTProto.txt` | text | hourly list (~340); the repo also publishes other protocols |
| `dubblebyte` | `dubblebyte/free-mtproto-proxies` → `all_proxies.txt` | text | tested every few hours (~200) |

The scraper/bot repositories reviewed in research (v2ray-scraper,
AnonProxies, ProxyCollector and similar) were tooling/other-protocol
references and need runners or credentials; raw MTProto-specific feeds give
the most direct value and are wired by default. A new feed is one entry in
`sources.yaml` under `proxy_sources` (or `DEFAULT_PROXY_SOURCES` in
`proxgate/telegram_proxy.py`), not a code change:

```yaml
proxy_sources:
  - name: my-feed
    url: https://raw.githubusercontent.com/owner/repo/main/proxies.txt
    format: text            # or 0xradikal-json
    verified: false
```

### How it works (design + operation plan)

1. **Collect + normalize** (`proxgate/telegram_proxy.py`): fetch all feeds
   (16 MB cap each, gzip-aware, stdlib HTTP), parse `tg://proxy?...` and
   `https://t.me/proxy?...` links, normalize server/port/secret and merge
   duplicates across feeds by `id = sha1(kind|server|port|secret)[:16]`.
   `source_names`, `source_verified`, country/ASN/RTT/uptime, etc. are merged
   and kept on the canonical record. Non-proxy lines and comments are ignored;
   malformed links are counted per-source instead of failing the refresh.
2. **Secret classification**: `ee…` = FakeTLS (with extracted SNI domain when
   valid), `dd…` = secure, other 16-byte hex = plain. The UI shows the type
   and SNI so users know whether a FakeTLS check applies.
3. **Server probe + SPEED TEST** (`refresh_proxies` / `speedtest_proxies`):
   one TCP connection per proxy runs the real protocol (default
   `proxy_full_probe: true`): for `ee…` FakeTLS secrets it sends a padded
   ClientHello whose random field is HMAC-SHA256(secret_key, hello) and
   verifies the server's HMAC reply (proving the server knows the secret, not
   just that it speaks TLS); then it sends an obfuscated2-wrapped
   `req_pq_multi` (AES-256-CTR stream derived from the secret) to Telegram DC 2
   and requires the `resPQ` reply to echo our fresh 128-bit nonce. The probe
   is dependency-free (pure-Python AES-CTR) so the same logic works in the
   standalone local agent. Recorded fields: `ok`/`latency_ms` (TCP), `tls_ok` /
   `tls_latency_ms` (secret-verified FakeTLS; `null` for plain/secure),
   `telegram_ok` / `rtt_ms` / `speed_ms` (end-to-end proof + timings), `level`
   (`none`→`tcp`→`tls`→`dc`) and categorized errors. Quick mode
   (`proxy_full_probe: false`) skips the Telegram step and only checks TCP +
   plain TLS with the SNI. Runs with bounded concurrency (default 128, 4 s
   per-proxy deadline with progress updates), so ~2k links finish in under a
   couple of minutes. Only working records (`telegram_ok`, or TCP `ok` in
   quick/legacy mode) are retained when they disappear from all feeds, for
   `proxy_retain_healthy_hours` (24 h), then re-probed and dropped if stale.
4. **Publish + persist**: the supervisor refreshes on boot, every
   `proxy_refresh_minutes` (60), or immediately via the panel refresh button;
   «⚡ SPEED TEST» triggers `speedtest_proxies` on the existing catalog without
   re-fetching feeds. The catalog lives in SQLite (`proxies` table); the state
   (`proxy_state`) carries source reports, totals (`reachable`, `tls_ok`,
   `telegram_ok`, `telegram_fail`, …), speed aggregates (`fastest_ms`,
   `avg_speed_ms`, `speed_tested`), progress and last error. Per-device/network
   local results (including local Telegram confirmation and local `speed_ms`)
   live in `proxy_local_results` keyed by `profile_key` (e.g.
   `Laptop::wifi`).
5. **Local probe** (`local_probe.py` + `local_gui.py`): switching ProxGate
   Local to «جستجوی پراکسی تلگرام» shows three organized views — تست و
   تنظیمات (config, limit/concurrency/timeout, full-probe + force toggles,
   progress with live Telegram-confirmed counts, catalog summary cards),
   لیست پراکسی‌ها (search, status/secret filters, speed sort, server + local
   badges) and خروجی‌ها (scope/format selectors plus quick export shortcuts).
   «شروع تست و SPEED TEST» asks the server for untested/due candidates, runs
   the same full MTProto probe from the laptop's own network with a thread
   pool (default limit 100, concurrency 8, timeout 4 s; the «تست کامل MTProto
   + SPEED TEST» toggle switches to quick TCP/FakeTLS), posts per-profile
   results, and refreshes the table. Locally dead links are skipped for that
   profile, fresh local passes are cached; «تست مجدد سالم‌های اخیر» forces a
   retest. Exports support `tg://proxy` or `t.me/proxy` and scopes
   `local_telegram`, `local_ok`, `telegram`, `healthy`, `tls`, `verified`,
   `all`.
6. **Safety**: every probe target is checked before dialing. Literal private,
   loopback, link-local/metadata, multicast and local-hostname targets are
   refused, and hostnames are resolved first so a public-looking name pointing
   at `127.0.0.1` / `169.254.169.254` is refused too (server and local agent).
   Feed metadata is rendered with `textContent`, never raw HTML. The
   `/api/local/*` proxy routes remain token-or-Basic-Auth scoped and cannot
   change panel settings.

Configuration defaults (validated in `proxgate/__main__.py`):

| key | default | meaning |
|---|---|---|
| `proxy_enabled` | `true` | run the periodic proxy catalog refresh loop |
| `proxy_refresh_minutes` | `60` | catalog refresh interval (1–1440) |
| `proxy_timeout_s` | `4.0` | per-proxy overall deadline for full server probes, in seconds (0.5–30) |
| `proxy_concurrency` | `128` | concurrent server probes (1–512) |
| `proxy_tls_probe` | `true` | perform secret-verified FakeTLS handshake for `ee…` secrets |
| `proxy_full_probe` | `true` | real MTProto + Telegram `req_pq_multi`/`resPQ` + SPEED TEST; `false` = quick TCP/TLS check only |
| `proxy_max_candidates` | `3000` | probe cap per refresh; higher-priority links win |
| `proxy_retain_healthy_hours` | `24` | keep/re-probe working links missing from all feeds |

### Proxy APIs

Admin (Basic Auth):

| method | path | purpose |
|---|---|---|
| GET | `/api/proxies` | catalog: `q`, `kind`, `status` (`telegram`, `telegram_fail`, `healthy`, `reachable`, `tls`, `tls_fail`, `unreachable`, `verified`, `local_telegram`, `local_ok`, `local_tested`, `local_untested`, …), `source`, `verified`, `type` (secret type), `sort` (`speed`, `local_speed`, `latency`, `local_latency`, `verified`, `country`, `server`, `port`, `recent`), `client`, `network`, `profile`, `limit`, `offset` |
| POST | `/api/proxies/refresh` | request an immediate refresh (fetch feeds + full probe + SPEED TEST; if this process owns the proxy loop) |
| POST | `/api/proxies/speedtest` | request a SPEED TEST + real Telegram verification over the existing catalog without re-fetching feeds |
| GET | `/api/proxies/export` | export lines: `format=tg|tme`, `scope=healthy|telegram|reachable|tls|verified|local_ok|local_telegram|local_tested|all`, plus same filters/profile |

Local probe token (`X-Probe-Token`) or Basic Auth:

| method | path | purpose |
|---|---|---|
| GET | `/api/local/proxies/catalog` | public-token view of the catalog (same filters as admin) |
| GET | `/api/local/proxies/candidates` | untested/due candidates for this profile (`client`, `network`, `limit` 1–500, `offset`, `force=1`) |
| POST | `/api/local/proxies/results` | record local probe results for `client`/`network` (max 1000 per request; accepts `telegram_ok`, `rtt_ms`, `speed_ms`, `level`, `tls_ok`/`latency_ms`, errors) |
| GET | `/api/local/proxies/export` | export scope lines (`local_telegram`, `local_ok`, `telegram`, `healthy`, `tls`, `verified`, `all`); candidates include the `secret` needed for full probing |

ProxGate Local loopback endpoints (used by its own page): `GET
/api/proxy/catalog`, `GET /api/proxy/export`, `GET /api/proxy/state`, `POST
/api/proxy/start`, `POST /api/proxy/stop`. The local app automatically obtains
the public probe token from `<panel>/local-client/config.json` (cached 5 min)
just like the VPN flow, so users do not copy tokens.

### What a probe proves — and what it does not

Full probes are deliberately honest and strong: `ok`/`latency_ms` is TCP
connect; `tls_ok` means the server passed the FakeTLS HMAC handshake derived
from our secret (a generic TLS server, wrong secret or masked port fails);
`telegram_ok` means the proxy relayed our obfuscated2 `req_pq_multi` to
Telegram DC 2 and returned a `resPQ` echoing our fresh nonce — i.e. the secret
works end-to-end for Telegram traffic right now. **SPEED TEST** is the timing
of that real path: `speed_ms` = TCP connect + handshake + Telegram reply
(lower is faster), `rtt_ms` isolates the Telegram round-trip,
`tls_latency_ms` the FakeTLS handshake and `latency_ms` TCP connect. Because
MTProto proxies only relay Telegram (not arbitrary HTTP), this is the
meaningful speed/latency metric rather than an HTTP Mbps download figure.

It still does not prove long-term stability, capacity under heavy traffic, or
that the operator is trustworthy (proxies see traffic metadata; the stream to
Telegram is MTProto-encrypted). Quick mode (`proxy_full_probe: false`)
reports only TCP/TLS and leaves `telegram_ok: null`. Upstream
`source_verified` flags stay separate as a feed-level hint. Treat free proxy
links as community infrastructure and avoid sending sensitive traffic through
unknown operators.

## Local probe (Iran / laptop network)

Configs that work from the gateway server do not always connect from a laptop
inside Iran, and vice versa. Any Windows user can test from their own network
without a terminal or SSH tunnel:

1. Open `https://<your-domain>/proxgate/local-client/` (shared public page).
2. Download one of the Windows builds:
   - **`ProxGateLocal-Setup.exe`** (recommended): per-user installer, no admin
     needed; installs to `%LOCALAPPDATA%\Programs\ProxGateLocal`, creates
     Desktop/Start Menu shortcuts and an uninstall entry in Settings → Apps.
     The same setup window can also build a portable copy next to the setup
     file. Silent switches: `/S [/D=<dir>] [--no-shortcuts] [--launch]` and
     `--portable [--dir=<dir>] [--no-launch]`.
   - **`ProxGateLocal-Portable.zip`**: portable folder with the exe and
     `README-PORTABLE.txt`.
   - **`ProxGateLocal.exe`**: single-file portable app (no install).
   All are built from `proxgate/local_gui.py` + `proxgate/win_setup.py` with
   PyInstaller (`python tools/build_windows.py`, outputs in `dist/` plus
   `dist/SHA256SUMS.txt`); no Python install is needed on the target PC.
   **Zero-config onboarding:** the Windows build has the public panel URL
   baked in as its default (`PUBLIC_PANEL_URL`, override with
   `PROXGATE_DEFAULT_SERVER` or `--server`) and automatically fetches the
   shared probe token from `<panel>/local-client/config.json` when the app
   opens (and again at start if needed). Normal users only choose their
   network/operator and press «شروع تست»; they never need to copy the Panel
   URL or X-Probe-Token. Both values are still shown on the public download
   page for manual/CLI use, and the CLI equivalent works as
   `python local_probe.py --server <panel> --token <token> --network wifi`.
   **Goal-based auto-continue:** the app takes a goal (connected / fast /
   google / gemini / fast-gemini / clean-IP) and a target count (default 10,
   e.g. «۱۰ کانفیگ جمینای سریع») plus a safety cap (`max_total`, default
   500). Each round pulls the next untested candidates from the server,
   posts results (so the per-device/network profile memory skips them next
   round), and automatically continues until the target is reached, the
   candidate pool is exhausted, the cap is hit, or the user presses stop.
   Progress shows goal hits/target, tested count, rounds, and batch progress.
   All helper processes (sing-box batches, headless Gemini browser) are
   spawned with `CREATE_NO_WINDOW`/hidden startup-info on Windows, so no CMD
   or console windows flash while the app runs in the background.
   **Previous successes & re-test:** successful local results are persisted
   per profile (with their raw share link, even after the source subscription
   stops listing them). After a page/app reload the app auto-loads the
   previously successful configs from `/api/local/results?only=success` via a
   new local `/api/previous` endpoint and shows them in a dedicated card (copy
   and QR work there too). «تست مجدد موفق‌های قبلی» starts a retest run: the
   server exposes `/api/local/retest_candidates?before=<epoch>` (oldest
   `tested_epoch` first, stored/current raw fallback), the app tests them in
   batches with the internet safeguards, and posts results; healthy configs
   stay in the success list/export and disconnected ones are removed.
   **Bulk previous-success export & text popup:** the previous-success card has
   «نمایش متن» (opens the same ordered popup), «کپی همه», `.txt`, `-sub.txt`
   and `ZIP` buttons; `GET /api/export-previous-all` returns
   `proxgate-previous-successful.zip` containing `previous-successful.txt` (raw
   links) and `previous-successful-sub.txt` (base64 subscription), and
   `/api/export-all` now includes `success.txt` / `success-sub.txt` too. Every
   export category (and the panel) has a «متن» button that opens a popup modal
   listing configs in ranked order (speed desc, latency asc) with per-config
   copy, copy-all, and plain/base64/ZIP downloads via
   `GET /api/local/export-items?category=all|success|connected|fast|google|gemini|clean_ip`
   (`previous`/`successful` are aliases of `success`).
   **Subscription refresh:** the collector already re-fetches all subscription
   sources every `refresh_minutes` (30 by default) and diff-persists the new
   harvest into `store.candidates`; new links get fresh tags so per-profile
   dead-tag memory never skips them, and the local goal-loop picks them up
   automatically on its next requests (diff-persistence is covered by tests).
   **Copy, QR and internet preflight:** in the results table every row has
   «کپی» (copies the raw share link via the authenticated server-side
   `/api/local/link?tag=...` lookup) and «QR» (opens a scannable SVG QR code
   for v2rayN/mobile import, generated locally with the pure-Python `qrcode`
   dependency). «کپی همهٔ کانفیگ‌های متصل» copies all connected configs from
   the current profile in one click, and each export category card also has
   its own copy button. Before any round, the local app measures the system's
   own internet reachability and baseline download speed; if offline or below
   the goal's required speed threshold it aborts with a clear message, and if
   the connection drops/slows during an all-failed batch it discards that
   batch instead of posting false "dead" tags to the profile memory.
   **Auto-speed mode (checkbox «حالت خودکار سرعت»):** tick it when the local
   internet is slow or changing. Before testing, the app measures the real
   baseline speed and derives `min_speed`, `fast_mbps`, the speed sample
   window and the minimum sample bytes dynamically: `min_speed` is ~15% of
   the local line (0.2–0.5 Mbps), `fast` is ~45% of it (capped at 10 Mbps),
   and slow links get a longer sample window. Auto mode never lowers the
   absolute usability floor: a speed sample must complete at least 64 KiB,
   and a config below 0.2 Mbps (~25 KiB/s) is reachable/ping-only, not
   connected or stable.
   Manual speed inputs are disabled while auto mode is on; targets never
   exceed the measured line speed, so low-speed internet no longer fails
   healthy configs. CLI equivalent: `--auto-speed`.
   **Connection stability:** every reachable config is probed repeatedly
   with small 2xx requests (default 3 attempts, 0.8s apart; configurable via
   `stability_attempts`/`stability_interval` and CLI `--stability-attempts` /
   `--stability-interval`). A config is `stable` only when all probes
   succeed (80% for >4 attempts) **and** the payload speed probe completed
   at least 64 KiB at no less than 0.2 Mbps. A throttled node that answers
   tiny 204 requests but stalls after 8–40 KiB is therefore `ok` (reachable)
   only and is excluded from `connected`, `stable`, `google`, `gemini` and
   the exported subscription lists. Even a slow config below `min_speed`
   can qualify, provided it passes that real-transfer floor. Results include attempts/success ratio/jitter
   and are stored in the per-profile memory. The new goal «کانفیگ پایدار
   (حتی با سرعت کم)» auto-continues until enough stable configs are found,
   and the `stable` export category produces `stable.txt` / `stable-sub.txt`
   plus `ZIP`/panel export cards.
   **Live resource monitor:** a «مصرف لحظه‌ای منابع سیستم (RAM / CPU)» card at
   the top of the local app samples the app process tree every 1.5s via
   `proxgate/resources.py` (psutil): the app's own RSS memory and peak, its
   CPU share of total system capacity, system CPU/RAM, and a breakdown across
   the main app / sing-box / Gemini headless browser / other children. It also
   estimates the load from the current form settings (limit, concurrency,
   timeout, speed sample size, goal, duration cap, proxy tab) with a low /
   medium / high badge and a collapsed «جزئیات، ریز مصرف و راهنمای تنظیمات»
   dropdown containing the breakdown, reasons for the current estimate, and a
   guide explaining which settings raise or lower RAM/CPU usage (e.g. large
   `limit` batches grow sing-box memory; concurrency 5–8 and headless Gemini
   Chromium checks are the heaviest; timeout and total run duration mostly
   extend time rather than peak).
   **Auto-update:** on startup (and periodically every 6 hours) ProxGateLocal
   checks the public manifest at `<panel>/local-client/update.json` (HTTPS
   required; plain HTTP is accepted only for loopback development). When a
   newer version is published, a notification banner appears on the local
   page with the version and release notes; clicking **به‌روزرسانی** downloads
   `ProxGateLocal.exe` with a live progress bar, requires a valid 64-hex
   SHA-256 from the manifest, verifies the PE header and digest, then launches
   the new exe with `--apply-update`: it waits for
   the running app to exit, replaces the executable in place (portable or
   installed, preserving `install.json`, data and shortcuts) and relaunches
   with the same arguments plus `--no-browser --host <bound-host> --port <bound-port>`,
   so the existing browser tab reconnects to the same local URL automatically
   (the page shows the download/restart progress and reconnects by itself).
   The app is single-instance per data directory: launching it again opens the
   already-running page instead of starting a second server, and the footer
   has a **خروج از برنامه** button that shuts the local server down cleanly.
   `tools/build_windows.py` writes `dist/latest.json` (version, sha256, size,
   notes, published_at) and `deploy.sh` uploads it next to the exe in
   `/var/lib/proxgate/bin/`.
   **Code signing (optional):** builds are unsigned unless a certificate is
   configured. Set `PROXGATE_SIGN_PFX` (with `PROXGATE_SIGN_PASSWORD`) or
   `PROXGATE_SIGN_THUMBPRINT` before `python tools/build_windows.py`; the
   script signs `ProxGateLocal.exe` (before packing the portable ZIP) and
   `ProxGateLocal-Setup.exe` with Authenticode/SHA-256 (`proxgate/signing.py`,
   `signtool.exe` located in `PATH`, `PROXGATE_SIGNTOOL`, or the Windows Kits
   directory; RFC 3161 timestamp defaults to `http://timestamp.digicert.com`,
   override with `PROXGATE_SIGN_TIMESTAMP`). Checksums and `latest.json` are
   computed from the signed files.
   The Vazirmatn Persian font (SIL OFL 1.1, `assets/fonts/OFL.txt`) is bundled:
   one variable WOFF2 serves the local web UI (preloaded + cached immutable),
   and only Regular/Bold TTFs are bundled for the Tkinter setup window, loaded
   per-process without installing the font on the system.
3. Portable builds keep cache/sing-box/Gemini profile and non-secret UI
   settings in `ProxGateLocal-data` next to the exe (the web page shows
   «حالت: پرتابل» and the data path), so the folder can be copied to another
   PC/USB. Installed builds keep data under the install folder (`data/`).
   Token/password are never saved.
   **Telegram proxy mode:** use the top switch **«جستجوی پراکسی تلگرام»** in
   ProxGate Local. Its sub-tabs organize the flow: **تست و تنظیمات** (full
   MTProto + SPEED TEST defaults: limit 100, concurrency 8, timeout 4 s; a
   toggle switches to quick TCP/FakeTLS; live progress shows Telegram-confirmed
   and TCP-ok counts), **لیست پراکسی‌ها** (search, status/secret filters,
   fastest-connection sort, server + local proof badges, copy/open) and
   **خروجی‌ها** (choose scope — local Telegram-confirmed, local healthy, server
   Telegram-confirmed, server healthy, FakeTLS, source-verified or all — and
   format `tg://proxy` / `t.me/proxy`, then copy/download; quick shortcuts
   remain). This mode shares the panel URL and client/network fields with VPN
   mode; the probe token is fetched automatically from the public config
   endpoint, and results are stored per `(client, network)` profile on the
   server (see the proxy section above).
4. In the local page opened in the browser, enter the panel URL shown on the
   public page (it is not baked into the build) and the **probe token** the
   admin shares from the panel's **تست لوکال (ایران)** tab, then click Start.
   The local page binds loopback only and rejects non-loopback `Host` headers,
   cross-site origins and non-JSON POSTs, so other websites or LAN devices
   cannot drive it or read results from it. The local server also refuses
   `--host` values outside loopback.
5. Results are saved per username/profile (`user-xxxxxx::wifi`, ...) and
   the panel has a profile selector; each category can be downloaded as `.txt`
   or `-sub.txt` (base64 subscription) or all at once as a ZIP for v2rayN, or
   viewed in the «متن» popup (ordered, numbered, per-item copy + download of
   the full previous-success list as plain, base64, or ZIP). Each installation
   gets a generated default username in `identity.json` (editable, DB-checked
   for uniqueness). The GUI's account card registers a password for optional
   cross-device sync with `/local-client/account/` on a phone; normal use
   stays in guest mode. The device name (`device_name`) is stored separately
   for the account device list.

The admin panel tab also shows/copies the public link and probe token, offers
the Setup exe (`GET /api/local/setup`), portable ZIP (`/api/local/portable`)
and single exe (`/api/local/gui`) cached in the state volume's `bin/`, and
keeps the stdlib-only `local_probe.py` as an optional CLI alternative
(`GET /api/local/agent`):

```bash
python local_probe.py --server https://<your-domain>/proxgate \
  --token <probe-token> --network wifi --limit 60 --concurrency 3 --min-speed 0.5 --fast-mbps 2
# optional account: --username user-abc123 --account-password 'secret' (add --register first time)
```

Without a token, `--user admin --password <panel password>` also works.
`PROXGATE_PANEL_PASSWORD` (or the interactive password prompt) is used when no
token is supplied. The agent:

- fetches candidate configs from `GET /api/local/candidates` — server-pool
  configs first, then the full latest harvest; only configs sing-box can run
  and only public targets are sent;
- downloads a matching sing-box binary through `GET /api/local/binary`
  (the server reaches GitHub even when the laptop network cannot; the release
  is cached on the server volume);
- tests each candidate from the laptop's own network with one local sing-box
  process per candidate:
  1. reachability (`test_url` must answer 2xx),
  2. **download speed** by fetching a Cloudflare speed sample
     (`--speed-url`, `--speed-bytes` default 1 MB, `--speed-timeout` 12 s)
     through the same tunnel; reports Mbps,
  3. exit country from Cloudflare `/cdn-cgi/trace`,
  4. Google reachability (`google.com/generate_204`),
  5. **Gemini (headless browser, no sign-in required)**: opens
     `gemini.google.com/app` in headless Chrome/Edge using a fresh temporary
     profile (never a signed-in account profile). If the route works the page
     renders the Gemini chat UI ("Hi, I'm Gemini. Where should we start?",
     `<assistant-messages>`), so Gemini is OK. If the route is blocked the
     rendered page is Google's `Error 403 (Forbidden)!!1` page
     ("403. That's an error. Your client does not have permission…") or a
     location-unavailable page ("This location is not available" / "not
     available in your country"), which marks Gemini blocked. No Google login
     is needed; `--gemini-login`/`--gemini-profile` are legacy and ignored by
     the check. `--gemini-check auto|browser|http|off` selects the mode (`http`
     is the old approximate check, kept only for debugging; `off` disables
     Gemini).
- computes categories: `connected` = reachability + speed ≥ `--min-speed`
  (0.5 Mbps); `fast` = connected + speed ≥ `--fast-mbps` (2 Mbps);
  `google` = connected + Google OK; `gemini` = connected + Gemini OK;
- posts per-tag results to `POST /api/local/results`; the panel shows a
  **لوکال (ایران)** badge on every pool row, a results table with latency,
  speed, Gemini/Google/location, and export cards;
- the candidates request is per device and current operator
  (`client=...&network=wifi|irancell|mci|other`): the CLI asks for the network
  if `--network` / `PROXGATE_NETWORK` is missing and the GUI has a required
  network selector. Locally failed configs are skipped for that device+network
  profile forever, passed ones are cached for `retest_ok_minutes`, and other
  devices/networks keep their own independent lists;
- writes four v2rayN-ready outputs into `--export-dir` (default
  `local-output/`): each category as `<category>.txt` (plain share links)
  and `<category>-sub.txt` (base64 subscription): `connected`, `fast`,
  `google`, `gemini`, plus regional slices of the connected set
  (`connected-europe.txt`, `connected-asia.txt`, … from each config's exit
  country). The panel's export cards do the same via
  `GET /api/local/export?format=plain|base64&category=connected|fast|google|gemini|all&region=...&country=...&client=...`.

`--offset` lets you test the next batch (`--limit 50 --offset 50`), `--tag
<tag>` retests one specific config (repeatable), `--force` ignores this
device's cached/dead list, and `--binary /path/to/sing-box` skips the download.
The agent tests with stock sing-box (no client-side Anti-DPI fragmentation);
configs needing that would be tested with a DPI-aware client instead.

## Android app (WebView + embedded xray-core)

The public page's Android card serves **`ProxGateAndroid.apk`** (arm64-v8a,
Android 8+, about 11 MB, signed with the repository's persistent release key
`android/proxgate-release.jks` so future builds install over each other).

- **Architecture:** a minimal Java Android app (no AndroidX/Compose) running a
  `WebView` page served from a bundled Go binary `libproxgateapp.so` on
  `127.0.0.1:18787`. A foreground service starts the Go engine; the Go binary
  embeds `xray-core` and tests candidates in-process (no sing-box executable
  needed on the phone).
- **How it tests:** the app fetches the panel URL + probe token automatically
  from `<panel>/local-client/config.json`, asks the user for the current
  network/operator (Wi-Fi / Irancell / MCI / other — required, saved per
  device+network profile), pulls candidates from `/api/local/candidates`, tests
  each `xray_profile` in-process, posts results to `/api/local/results`, and
  loads the server-built exports (`connected`, `fast`, `google`, `gemini`,
  `clean_ip`) through `/api/local/export`.
- **Checks per config:** reachability (2xx), adaptive 2-second download speed
  sample (Mbps), exit country/colo via Cloudflare trace, Google 204, Gemini
  API + web region-wall text. Android cannot drive a signed-in Chromium
  browser, so the Gemini result is marked as the approximate `http` method and
  the UI shows a note saying so.
- **Supported configs:** all candidates that have an Xray outbound
  (`xray_profile` in the panel's candidate payload — vless/vmess/trojan/ss,
  reality, ws/grpc/xhttp/tcp+http, etc.). sing-box-only configs (hysteria2,
  tuic, plaintext public VLESS, legacy ciphers) are skipped and counted
  (`skipped_singbox_only`) without marking them dead in the panel memory.
- **Export & copy:** the WebView talks to the Go server only (same-origin);
  Android bridge methods copy links to the clipboard and save `.txt` /
  `-sub.txt` subscription files into `Downloads` via MediaStore (API 29+), with
  an app-specific Downloads fallback on older Android.
- **Security:** the Go server binds loopback only and validates `Host`,
  `Origin`, and JSON POST `Content-Type`; the Android network-security config
  allows cleartext only for `127.0.0.1`/`localhost`; WebView has file access
  disabled, JavaScript interface limited to copy/save/exit, and a restrictive
  CSP. No token/password is persisted by the app.

Build (Go binary + APK):

```bash
# Go engine for Android (or build via the golang:1.26 Docker image)
(cd go && CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags="-s -w" \
  -o ../android/libs/arm64-v8a/libproxgateapp.so ./localapp)

# Package resources + Java + DEX + aligned/signed APK (uses local Android SDK + JDK)
python tools/build_android.py --go-binary android/libs/arm64-v8a/libproxgateapp.so
# -> dist/ProxGateAndroid.apk (uploaded by deploy.sh into /var/lib/proxgate/bin/)
```

Tests: `go test ./...` covers both `proxgate-go` and `localapp` (including a
full embedded-xray probe against a local test server and concurrent probes);
Playwright mobile-viewport checks verify the WebView page has no JS errors or
horizontal overflow.

## Use it from another container

```yaml
services:
  your-app:
    networks: [egress]
    environment:
      HTTP_PROXY: http://proxy-gateway:8080
      HTTPS_PROXY: http://proxy-gateway:8080
      ALL_PROXY: socks5h://proxy-gateway:1080

networks:
  egress:
    external: true
    name: proxy-gateway-net
```

Use `socks5h://` rather than `socks5://` so DNS is resolved at the far end;
`http://` already does this.

The proxy ports are not published to the host. A proxy bound to `0.0.0.0` on
the host interface is an open relay — if you need one from your laptop, use an
SSH tunnel (`ssh -L 8080:proxy-gateway:8080`).

## Configure

Everything lives in `sources.yaml`:

| key | meaning |
|---|---|
| `sources` | subscription URLs; a dead source is skipped, never fatal |
| `test_url` | a config must answer this with 2xx (no redirects) to count as working |
| `max_proxies` | how many working configs to keep |
| `max_test` | how many candidates to test per cycle (bounds CPU), shared between sources in proportion to their size |
| `concurrency` | how many cores run at once |
| `timeout_s` | per-config test request timeout |
| `refresh_minutes` | re-harvest and hot-swap interval |
| `retest_ok_minutes` | how long a passed server/local test is cached before re-testing (default 180; failed is permanent) |
| `config_path` / `xray_config_path` | where each core's generated config lands |
| `xray_socks_port` | Xray's loopback-only port; sing-box chains to it |
| `cf_rescue` | retry failed Worker configs against a discovered clean Cloudflare edge (default `true`) |
| `cf_probe_count` | Cloudflare edge IPs probed per rescue scan (default 48) |
| `cf_keep` | fastest working clean edge IPs cached on the volume (default 6) |
| `max_rescue` | maximum failed Worker configs retried per cycle (default 40) |
| `proxy_enabled` / `proxy_refresh_minutes` | Telegram proxy refresh loop on/off and interval (default true / 60) |
| `proxy_timeout_s` / `proxy_concurrency` / `proxy_tls_probe` | server probe deadline (default 4 s), concurrency (128) and FakeTLS toggle |
| `proxy_full_probe` | real MTProto + Telegram verification + SPEED TEST (default true; false = quick TCP/TLS only) |
| `proxy_max_candidates` / `proxy_retain_healthy_hours` | per-refresh probe cap (3000) and retention of working links missing from feeds (24 h) |
| `proxy_sources` | optional list of `{name, url, format: text|0xradikal-json, verified}` feeds (defaults to the five built-in feeds) |

Adding a source is a YAML line (or an add button in the panel), not a code
change. Currently configured feeds start with smaller curated active feeds
(`MatinGhanbari/v2ray-configs` `super-sub.txt`, `LalatinaHub/LatinaSub`
`result/sub`, `iampedii/whitedns-sub` `base64.txt`, `MhdiTaheri/V2rayCollector`
`sub/mix`, `Au1rxx/free-vpn-subscriptions` `output/v2ray-base64.txt`) placed
early so their fresh links are prioritized for server tests and local probes,
then 0xRadikal's `verified/configs.txt` superset tier (refreshed about every
15 minutes; the `top100`, `google` and `secure` tiers are strict subsets and
are not harvested separately), plus `barry-far/V2ray-config/Sub1.txt`,
`ermaozi/get_subscribe` and `mahdibland/ShadowsocksAggregator/Eternity.txt`.
The previous `Delta-Kronecker/V2ray-Config` feed was removed (repo returns 404).

Fresh/unseen harvest links get first claim on the per-cycle test budget (up to
75% of `max_test`), and the remaining budget revalidates due cached winners, so
new subscriptions cannot be starved by old `server_tests` memory. Local-probe
candidates are ordered pool → current harvest → (fallback only) historical
server winners, and large stale server-memory rows are pruned automatically.

## Verify

```bash
# exit IP through the gateway is not the host's
docker run --rm --network proxy-gateway-net curlimages/curl -s \
  -x http://proxy-gateway:8080 https://api.ipify.org

# and with an empty pool it must fail, not leak
python -m proxgate once --config <(printf 'sources:\n  - name: dead\n    url: https://example.invalid/x\nconfig_path: /tmp/s.json\n')

# healthcheck directly
docker exec proxy-gateway python -m proxgate.health
```

## Tests

```bash
pip install -e '.[test]'
python -m pytest tests/ -q
```

387 Python tests (plus Go tests for `proxgate-go` and `localapp`) cover fail-closed configs, link parsing,
Telegram proxy parsing/collection/catalog refresh/SSRF guards and local proxy mode (panel + ProxGate Local),
subscription decoding, sampling, rollback, SSRF guards, tester status rules,
TCP precheck and batched test configs, Go-engine integration and fallback,
Xray transports/ciphers, Cloudflare clean-IP rescue and SNI diagnosis,
server/local test memory and dead-tag pruning, per-(device, network)
profiles and operator aliases, country/region mapping and regional exports,
local-probe agent/batched runner/adaptive speed/Google/Gemini/export,
probe-token auth, public local-client downloads, per-client local results,
local GUI/portable runtime and hardening (loopback/Host/Origin/HTTPS checks),
Windows installer helpers, code-signing helpers, panel auth throttling, SQLite persistent
state, graceful shutdown, and the panel's auth/API/config/blacklist routes.

## Performance notes (multi-stage image, SQLite, Go engine)

- **No httpx**: subscription fetching, binary downloads and panel egress
  checks use the Python standard library; the runtime image installs only
  PyYAML and ships no curl/unzip/tar/gzip tools (multi-stage `Dockerfile`).
- **SQLite state**: `store.py` keeps history, pool metadata, blacklist,
  candidates, server test memory and per-profile local results in
  `state.db` (WAL, diff updates) and migrates the legacy JSON files once;
  the old JSON files are no longer rewritten every cycle.
- **Candidate parse cache**: panel local-probe endpoints parse/render each
  share link once and reuse the result across requests.
- **Server-side reachability precheck**: before full tests, every harvested
  TCP config is checked from the server with bounded concurrency and SSRF
  pinning; failures become permanent `dead` tags and are filtered out of local
  candidate/retest lists. The full tester also keeps its TCP precheck before
  starting any core; batches pack up to 16 candidates per sing-box/Xray
  process.
- **Go test engine (`go/`, `proxgate-go`)**: a static Go binary embeds
  `xray-core` as a library and tests all Xray-renderable links in one process
  with one loopback HTTP inbound per candidate; the Python gateway invokes it
  over JSON stdin/stdout and keeps the batch-core path as an automatic
  fallback. Only sing-box-only links (hysteria2/tuic/plaintext vless/etc.)
  spawn sing-box batches. The Go engine is built in its own Docker stage and
  also exposes `proxgate-go version`.

## Layout

| file | role |
|---|---|
| `proxgate/links.py` | share link → core-neutral `Link` → sing-box outbound; target blocklist helper |
| `proxgate/subscription.py` | base64 / plain / JSON subscription bodies (stdlib HTTP) |
| `proxgate/tester.py` | TCP precheck + Go engine + batched core testing, bounded and SSRF-guarded |
| `proxgate/go_tester.py` | JSON client for the in-process Go/xray-core test engine |
| `go/` (`main.go`) | `proxgate-go`: static Go binary using embedded `xray-core` |
| `go/localapp/` | Android/desktop host server: embedded xray-core prober + mobile WebView UI (`ui.html`) |
| `android/` | Native Android shell (`MainActivity`, foreground `ServerService`, manifest, resources, signing key) |
| `tools/build_android.py` | Gradle-free APK build/package/sign pipeline using Android SDK build-tools |
| `proxgate/cloudflare.py` | clean Cloudflare edge IP discovery, Worker rewriting and SNI diagnosis |
| `proxgate/geo.py` | offline country-code → continent mapping for exit-IP classification |
| `proxgate/networks.py` | operator/network aliases (Wi-Fi/Irancell/MCI/other) and per-(device, network) profile keys |
| `proxgate/binaries.py` | fetch-on-demand sing-box binary cache for local probes |
| `proxgate/local_probe.py` | standalone stdlib agent run on the laptop (batched sing-box, adaptive speed, Gemini checks) |
| `proxgate/local_gui.py` | local web-GUI launcher for the Windows `ProxGateLocal.exe` |
| `proxgate/signing.py` | optional Authenticode signing helpers for the Windows build |
| `tools/proxgate_local_entry.py` | PyInstaller entry point for `ProxGateLocal.exe` |
| `proxgate/config.py` | the sing-box config, and the fail-closed rule |
| `proxgate/xray.py` | the same Link in Xray's dialect, same fail-closed rule |
| `proxgate/collector.py` | one cycle: fetch → parse → filter → test → stage → validate → swap |
| `proxgate/__main__.py` | supervisor: config validation, cores, snapshot/rollback, shutdown, panel wiring |
| `proxgate/telegram_proxy.py` | Telegram MTProto proxy feed collection/parsing, catalog refresh, TCP+FakeTLS probing and target guard |
| `proxgate/store.py` | SQLite state for history/pool/blacklist/candidates/server-tests/local results and proxy catalog/local results |
| `proxgate/panel.py` | authenticated panel HTTP API + controller |
| `proxgate/panel_ui.py` | embedded single-page Persian UI |
| `proxgate/health.py` | stdlib healthcheck: a real request through our own inbound |

## Security & privacy

- The local Windows app (`ProxGateLocal.exe`) is loopback-only: the server
  binds `127.0.0.1`, refuses non-loopback `--host` values, validates the `Host`
  header (DNS-rebinding protection), rejects cross-site `Origin` /
  `Sec-Fetch-Site` requests and non-JSON POST bodies, and sends a restrictive
  CSP plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer`. Token/password live only in memory, are
  never written to `settings.json`, and the computer hostname is not sent by
  default.
- Auto-update requires HTTPS (plain HTTP is accepted only for loopback),
  a manifest with a valid 64-hex SHA-256 and a matching PE executable digest.
- The gateway panel enforces HTTP Basic Auth with constant-time comparisons,
  throttles repeated failed auth attempts per client IP (using the right-most
  `X-Forwarded-For` hop appended by the trusted proxy, never the
  client-controlled first entry), rate-limits account login/register/guest
  actions, sanitizes the `X-Forwarded-Prefix` header, keeps state-changing
  POSTs behind a custom header, and serves security headers (CSP,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `nosniff`; add
  HSTS at the TLS proxy). Harvested links and proxy hostnames are resolved and
  validated once, then all test/probe connections are pinned to the validated
  IP (SNI/Host preserved) to close DNS-rebinding TOCTOU; guest profiles are
  bound by a per-installation guest token and password changes revoke existing
  sessions.
- The public surface is deliberately small: `/local-client/*` only serves the
  download page, logo/font assets, `local_probe.py`, the update manifest and
  the uploaded build artifacts; `/api/local/*` requires the probe token and
  cannot read or change panel settings; everything else requires admin auth.
- No secrets, server IPs, hostnames, domains or personal identifiers are
  committed. Configure them only in the host's private `.env` (chmod 600) or
  CI secrets; `.gitignore` excludes `.env`, logs, build outputs and
  `local-output/`.
- The host's public IP cannot be hidden by application code: a public domain's
  DNS A record reveals it. If hiding the origin IP matters, front the domain
  with a CDN/reverse proxy (for example Cloudflare proxy) and restrict the
  origin firewall to the CDN's ranges. The app itself never prints or returns
  the server IP.
- Keep the reverse proxy on TLS, publish the panel port to host loopback only
  (the default compose binding), and never expose the proxy ports directly.

## Known limits

- The pool is free public configs: expect churn and a low yield. The last live
  pool was only 4 working `shadowsocks` configs out of 400 tested. Free proxy
  operators can see traffic metadata; links with `allowInsecure`/`insecure`
  skip TLS verification to the proxy server. Do not send secrets over
  plaintext HTTP through this gateway; rely on end-to-end TLS for anything
  sensitive.
- `hysteria2` and `tuic` are UDP/QUIC: they work only where the path allows UDP.
- Xray's balancer ranks members with `leastPing`, which needs its observatory
  enabled — without one it has no latency data and picks arbitrarily.
- Xray's plaintext-`vless` rule is stricter than its own error message says. It
  refuses with "prohibited unless the server address is a private IP or
  domain", but a domain is refused too; only private/loopback addresses pass.
  One such link in a pool fails the *entire* Xray config, so those links are
  routed to sing-box instead — see `_refused_by_xray`.
- The candidate budget is split between sources, but the *kept* pool is not:
  the fastest `max_proxies` links win regardless of origin. A large source can
  still take every slot of the final pool if its links happen to be fastest.
- A full cold cycle can still take tens of seconds to a couple of minutes on a
  CPU-throttled host (mostly network waits); tune `max_test`/`concurrency`
  from the panel if needed. On shutdown an in-flight cycle is cancelled
  immediately.
- The Go engine currently covers the Xray-renderable majority of candidates;
  the Python supervisor/panel and sing-box-only paths remain in place. A full
  Go orchestrator/panel rewrite is the next possible step.
