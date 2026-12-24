# Flags and environment variable reference

Every `-e` var, `-v` mount, and CLI flag this tool actually reads, organized
by the tier model from [README.md](./README.md#the-tier-model). Nothing
here is required beyond `CROWDSEC_LAPI_URL` (`issues` and `blocklist-check` run
without even that) — everything else unlocks a
specific check, and every credential/mount-gated check degrades gracefully
(prints what it's missing and why, then exits 0) if its inputs aren't set.
One deliberate exception: `check_hub_update_cron.sh` always prints its
recommendation regardless of any mount, since it's universally relevant
advice rather than a setup-specific integration — see its own header
comment and `DESIGN.md` for why.

If you'd rather not track any of this by hand, [`wizard.sh`](./wizard.sh)
prompts for whatever a given action actually needs and remembers your
answers — see the Quick start section of the README. This file is the
reference for the manual `docker run` route, and for wizard.sh's own flags.

## Quick reference

| Variable / flag | Tier | Unlocks | Required alongside it |
|---|---|---|---|
| `CROWDSEC_LAPI_URL` | 0 | Everything except `issues` and a URL-only `blocklist-check` | — |
| `CROWDSEC_METRICS_URL` | 0 | Accurate log-parsing-activity check when metrics isn't on the same port as LAPI | — |
| `CROWDSEC_BLOCKLIST_ORIGINS` | 1 | Which ban origins `blocklist-check` compares with | `CROWDSEC_LAPI_URL` and `CROWDSEC_LAPI_KEY` |
| `BLOCKLIST_MAX_BYTES` | — | Tuning only — largest list `blocklist-check` accepts (default 50 MiB) | — |
| `METRICS_POLL_GAP` | 0 | Tuning only — seconds between the two metrics samples (default `10`) | — |
| `TRAEFIK_BOUNCER_URL` | 0 (optional) | Bouncer-type fingerprinting — legacy ForwardAuth-style bouncer | — |
| `TRAEFIK_API_URL` | 0 (optional) | Bouncer-type fingerprinting — modern Traefik plugin bouncer | Traefik must have `--api.dashboard=true` |
| `TRAEFIK_PROTECTED_URL` + `TRAEFIK_DIRECT_URL` | 0 (optional) | Auth-bypass comparison check | Both must be set together |
| `-v .../crontab:/mnt/cron/crontab:ro` (or `cron.d`) | 0 (optional) | Confirms a cron job keeps `cscli hub` current — advisory prints either way | Read-only mount, see below |
| `CROWDSEC_LAPI_KEY` | 1 | Ban-count stats (automatic) + `check-ip` — the block checker; the comparison in `blocklist-check` (with `CROWDSEC_LAPI_URL`) | A dedicated **read-only** bouncer key |
| `CROWDSEC_MACHINE_CREDENTIALS_FILE` | 2 | `live-test` — proves blocking works end-to-end; adds ban detail, history and allowlist status to `check-ip` | A `-v` mount (see below) + a machine credential |
| `CROWDSEC_VERSION_HINT` | optional | CVE checking against a hardcoded, unmaintained list — see caveat below | — |
| Tier-3 `-v` mounts | 3 | `DOCKER-USER` chain evidence, duplicate-acquisition detection, syslog hinting, compose-file hardening, challenged clients in `check-ip` | Read-only host file mounts, see below |

## `blocklist-check` — the list your firewall reads

```bash
# URL only: it answers, and every line is an address or range
docker run --rm modem7/crowdsec-troubleshooter \
  blocklist-check http://blocklist-mirror:41412/security/blocklist

# With a read-only bouncer key: also compare it with what CrowdSec has banned
docker run --rm -e CROWDSEC_LAPI_URL=http://crowdsec:8080 -e CROWDSEC_LAPI_KEY=... \
  -e CROWDSEC_BLOCKLIST_ORIGINS=crowdsec,cscli \
  modem7/crowdsec-troubleshooter blocklist-check http://blocklist-mirror:41412/security/blocklist
```

- **List format:** plain text, one address or range per line. Blank lines and
  lines starting with `#` or `;` are skipped. The
  [official mirror](https://github.com/crowdsecurity/cs-blocklist-mirror)'s
  `plain_text` format fits.
- **Limits:** a list over 50 MiB fails (`BLOCKLIST_MAX_BYTES` changes that),
  and an entry shorter than `/8` (IPv4) or `/16` (IPv6) is a warning.
- **`CROWDSEC_BLOCKLIST_ORIGINS`:** set it when your mirror uses
  `only_include_decisions_from`, with the same values. Without it the list is
  compared with every ban, community ones included. It is also what lets the
  check name a ban hidden by a longer one
  ([crowdsec#3373](https://github.com/crowdsecurity/crowdsec/issues/3373)).
- **Comparison:** `ban` decisions only, the mirror's default. A range in the
  list counts as matching when it holds a banned address. An address listed
  only because of another decision type, such as `captcha`, is not reported. A mirror that
  filters by scenario will show those bans as missing.
- **Exit codes:** `0`; `1` when the list or LAPI failed; `2` usage. A list
  that differs from CrowdSec is a warning (`0`), since the mirror only
  refreshes every so often.
- Firewall-side state (what it has loaded, its block rules) is not checked.

## `issues` — offline known-issues reference

```bash
docker run --rm modem7/crowdsec-troubleshooter issues
docker run --rm modem7/crowdsec-troubleshooter issues search bridge
docker run --rm modem7/crowdsec-troubleshooter issues <id>
```

No flags, no env vars, no `CROWDSEC_LAPI_URL` — the only action in this tool
that needs literally nothing set. Browses `lib/known_issues.sh`, a curated
knowledge base of common CrowdSec/CrowdSec+Traefik problems baked into the
image at build time, not fetched at runtime. See the README's "Known-issues
reference" section for the full explanation.

## Tier 0 — nothing but `CROWDSEC_LAPI_URL`

```bash
docker run --rm -e CROWDSEC_LAPI_URL=http://crowdsec:8080 modem7/crowdsec-troubleshooter
```

- **`CROWDSEC_LAPI_URL`** *(required)* — LAPI's address. Use the
  docker-compose service name (`http://crowdsec:8080`) if this container
  joins the same docker network (`docker run --network <name> ...`);
  otherwise a LAN IP/hostname + published port both work, but
  `check_lapi_url_scope.sh` will flag that pattern as a heads-up, not an
  error — it can't tell whether that port is also reachable from outside
  your LAN, only that it's not the internal-networking shape.
- **`CROWDSEC_METRICS_URL`** *(optional)* — where CrowdSec's Prometheus
  endpoint lives. If unset, the tool guesses by swapping `:8080` for
  `:6060` in `CROWDSEC_LAPI_URL` — that guess only works if your LAPI port
  literally contains `:8080` (e.g. it breaks for a published port like
  `:19818`). Set this explicitly whenever LAPI and metrics are on different
  published ports. Also needs `prometheus.listen_addr: 0.0.0.0` in
  crowdsec's own `config.yaml` — the default `127.0.0.1` is loopback-only
  and invisible to a sibling container even on the same docker network.
- **`METRICS_POLL_GAP`** *(optional, default `10`)* — seconds between the
  two samples the metrics-liveness check compares to detect activity.
- **`TRAEFIK_BOUNCER_URL`** *(optional)* — your Traefik bouncer's own
  service address, e.g. `http://traefik-bouncer:8080`. Fingerprints the
  legacy ForwardAuth-style bouncer directly; a non-match doesn't prove the
  modern plugin bouncer is running instead — set `TRAEFIK_API_URL` too if
  you want that checked.
- **`TRAEFIK_API_URL`** *(optional)* — Traefik's own internal API address,
  e.g. `http://traefik:8080` (requires `--api.dashboard=true` on Traefik).
  Confirms the modern **plugin** bouncer, which runs in-process inside
  Traefik with no separate service to ping — this is CrowdSec's current
  recommended approach, and the only way to positively confirm it rather
  than just failing to find the legacy one. Set either or both of
  `TRAEFIK_BOUNCER_URL`/`TRAEFIK_API_URL` — `check_bouncer_type.sh` checks
  whichever you've configured and reports a combined result.
- **`TRAEFIK_PROTECTED_URL`** + **`TRAEFIK_DIRECT_URL`** *(optional pair)* —
  the normal auth-gated URL for a service, and its raw internal address.
  Set both to check whether the backend enforces its own auth or relies
  entirely on the router/middleware layer (bypassable by anything that can
  reach the backend directly).
- **Cron mount** *(optional)* — `check_hub_update_cron.sh` always prints a
  recommendation to run `cscli hub update && cscli hub upgrade`
  periodically (nothing else keeps scenarios/collections current). Mount a
  crontab export to confirm it's actually there instead of just
  suggesting it: `-v /path/to/crontab:/mnt/cron/crontab:ro` for a single
  file (e.g. `crontab -l > /path/to/crontab`), or
  `-v /etc/cron.d:/mnt/cron/cron.d:ro` for a system-wide cron.d directory.
  Either or both — it scans whatever's actually mounted.

## Tier 1 — a dedicated read-only bouncer key

```bash
docker run --rm -e CROWDSEC_LAPI_URL=... -e CROWDSEC_LAPI_KEY=... \
  modem7/crowdsec-troubleshooter check-ip 198.51.100.23
```

- **`CROWDSEC_LAPI_KEY`** — a bouncer API key, read-only by construction
  (bouncer keys can only read decisions, never create/delete them). Get one
  with `docker run --rm modem7/crowdsec-troubleshooter setup
  add_readonly_bouncer` — it prints the one `cscli bouncers add` command to
  run on your CrowdSec server (this can't be done over the network; bouncer
  registration is a database operation, not an LAPI HTTP endpoint) and the
  matching `setup remove_readonly_bouncer` output for undoing it later.
- **Runs automatically** once set, as part of the default wellness sweep
  (`--tier 1` or higher): a ban-count summary (`check_ban_stats.sh`) —
  total active decisions broken down by scope and origin, visible proof
  CrowdSec is actually enforcing something, not just running. Needs no
  argument, unlike `check-ip`, so it doesn't need to be invoked by name.
- **CLI arguments**: `check-ip [--json] [--exit-code] <ip-address>...` —
  one or more IPs. Stays a named action, since it needs to be told which
  IP. `blocklist-check <url>` is the other tier1 action that needs an argument.
- **Exit codes**: by default `0`, or `1` when a LAPI lookup failed.
  With `--exit-code` or `--json`:

  | Code | Meaning |
  |---|---|
  | `0` | No IP is banned |
  | `3` | At least one IP is banned (wins over `1`) |
  | `1` | None banned, but at least one could not be checked (no credential, LAPI unreachable, or no bouncer key and no local ban) |
  | `2` | Usage error |

  A simulated decision (seen only with a machine credential) is shown but does
  not count as banned. Any other
  decision counts, a `captcha` one too (see its `type`). Give IPv6 addresses
  in their short form.
- **`--json`** prints `{"results": [...]}`, one entry per IP: `ip`, `status`
  (`banned`, `not_banned`, `unknown`), `address` (`private`, `cgnat` or
  null), `allowlisted` and `allowlist_reason`, `decisions` (each with
  `detail`), `past_alerts`, `challenges` and `errors`. An IP whose lookup
  failed has only `ip`, `status` and `errors`. `allowlisted` and
  `past_alerts` are null without a machine credential, `challenges` without
  an access log. `address` is null for a public IP, `allowlist_reason` when
  there is none, and `detail` when no request is behind the ban or no alert
  was read.
- **With a machine credential as well** (tier 2, mounted as below),
  `check-ip` also shows the service, client, request paths, event count,
  time window, past bans and whether the IP is on a server allowlist
  (`cscli allowlists`; parser whitelists are not visible over the API).
  Query strings are never printed, because they carry session tokens. Path
  segments that look like a token (JWT, UUID, long hex or a long mix of
  letters and digits) show as `<removed>`, and so do such words in user
  agents and ban reasons. A token that is short, made of letters only, or of
  words and numbers joined by dashes can still slip through.
- **With the Traefik access log mounted**
  (`-v /path/to/access.log:/mnt/traefik/access.log:ro`, JSON or common
  format), `check-ip` also counts bot-challenge traffic for the IP, which
  shows clients that were challenged but not yet banned. Requests to the
  challenge's own paths are certain; a `200` that reached no backend is only
  *likely* a challenge page, since other middlewares answer the same way.
  The last 20000 log lines that mention the IP are read.
  The log must record the real client address (behind another proxy, Traefik
  needs `forwardedHeaders.trustedIPs`). `TRAEFIK_ACCESS_LOG_PATH` overrides
  the path.

## Tier 2 — a machine credential (read-write)

```bash
docker run --rm -e CROWDSEC_LAPI_URL=... \
  -e CROWDSEC_MACHINE_CREDENTIALS_FILE=/creds/machine.json \
  -v /path/on/host/machine.json:/creds/machine.json:ro \
  modem7/crowdsec-troubleshooter live-test --target-url https://your-service.example.com
```

- **`CROWDSEC_MACHINE_CREDENTIALS_FILE`** — the **in-container** path to a
  small JSON file: `{"login": "...", "password": "..."}`. This is read from
  inside the container, so it must be bind-mounted in with `-v` — setting
  the env var alone does nothing, the path has to actually resolve inside
  the container's filesystem.
- The **login/password**, not a ready-made token: run
  `docker run --rm modem7/crowdsec-troubleshooter setup register_machine`
  for the full walkthrough. In short: `docker exec crowdsec cscli machines
  add troubleshooter --auto` on your CrowdSec server prints a Login and
  Password — save those two as the JSON above. The tool logs in fresh
  (`POST /v1/watchers/login`) on every run to mint a short-lived token, so
  the credential file never goes stale between runs.
- Treat this credential like an admin password, not like the block-checker
  key: it **can** create/delete real CrowdSec decisions. It **cannot**
  touch Docker, your host system, or anything outside CrowdSec's own ban
  list. `setup unregister_machine` prints the matching teardown.
- **CLI argument**: `live-test --target-url <url>` — the service to prove
  blocking against. Adds a short-lived (60s) real ban on this container's
  own outbound IP, confirms the target returns 403, removes the ban, and
  confirms access is restored — the actual proof that blocking works
  end-to-end, not just that it's configured.

## Tier 3 — read-only host file mounts

No env vars — each of these is a `-v` mount at a fixed path. Nothing here
needs `docker.sock`; these are all plain read-only bind mounts of files you
already have on the host.

```bash
docker run --rm -e CROWDSEC_LAPI_URL=... \
  -v /path/to/firewall-bouncer.yaml:/mnt/bouncer/firewall-bouncer.yaml:ro \
  -v /path/to/firewall-bouncer.log:/mnt/bouncer/firewall-bouncer.log:ro \
  -v /path/to/docker-compose.yml:/mnt/compose/docker-compose.yml:ro \
  -v /path/to/crowdsec/config/acquis.yaml:/mnt/crowdsec/acquis.yaml:ro \
  -v /path/to/crowdsec/config/log:/mnt/crowdsec:ro \
  modem7/crowdsec-troubleshooter --tier 3
```

| Mount (container path) | Unlocks |
|---|---|
| `/mnt/bouncer/firewall-bouncer.yaml` | `DOCKER-USER` iptables chain evidence, read from the firewall bouncer's own config |
| `/mnt/bouncer/firewall-bouncer.log` | Same check, corroborated from the bouncer's own log |
| `/mnt/compose/docker-compose.yml` | Compose-file hardening audit (e.g. `docker.sock` mount patterns) |
| `/mnt/crowdsec/acquis.yaml`, `/mnt/crowdsec/acquis.d/` | Duplicate-acquisition-entry detection (a documented install-wizard re-run bug) |
| `/mnt/crowdsec` (containing `crowdsec.log`) | Syslog hinting — notices when crowdsec's own log is suspiciously empty and points at syslog/journalctl instead |
| `/mnt/traefik/access.log` | `check-ip` only: clients sent the bot challenge (needs no `--tier 3`) |

Mount only the ones you want; each check independently reports what it's
missing (with the exact `-v` line to add) if its specific mount isn't
present. `--tier 3` runs every tier up to and including 3 — omit it and the
tool auto-detects the highest tier your current flags/mounts satisfy.

## Optional / advanced overrides

Rarely needed — mostly for forks, CI, or working around something specific.

| Variable | Default | Purpose |
|---|---|---|
| `CROWDSEC_VERSION_HINT` | unset | Feeds `versioncheck/cve.sh`'s CVE check. **Caveat**: this is a hardcoded, unmaintained CVE list — a clean result here is not a real guarantee. Check CrowdSec's own security advisories directly for anything current. |
| `IMAGE_FRESHNESS_REPO` | `modem7/crowdsec-troubleshooter` | Which GitHub repo the image-freshness check compares its build commit against — only relevant for a fork. |
| `GITHUB_API_BASE` | `https://api.github.com` | Test-only override for the image-freshness check's API endpoint. |
| `IP_ECHO_URL` | `https://api.ipify.org` | Test-only override for `live-test`'s self-IP lookup. |
| `TRAEFIK_ACCESS_LOG_PATH` | `/mnt/traefik/access.log` | Where `check-ip` reads the Traefik access log. |
| `CRON_MOUNT_BASE` | `/mnt/cron` | Test-only override for the cron-mount base path — real usage always mounts to the fixed default. |
| `APPSEC_PROBE_POLL_ATTEMPTS` | `5` | Test-only override for `test_appsec_probe.sh`'s poll attempt count. |
| `APPSEC_PROBE_POLL_INTERVAL` | `3` | Test-only override (seconds) for `test_appsec_probe.sh`'s poll interval — real usage waits long enough for CrowdSec's alert aggregation delay. |

## `wizard.sh` flags

Host-side only (Linux, runs on the Docker host, not inside the container —
see the README's Quick start for why). Full usage: `./wizard.sh --help`.

| Flag / env var | Purpose |
|---|---|
| `--file <path>` | Credentials file to load/save (default `./.crowdsec-troubleshooter.env`) |
| `--compose <path>` | A `docker-compose.yml` to auto-suggest values from (best-effort — see the README). If omitted, the wizard first tries to find it itself: it looks for a running container whose image is `crowdsecurity/crowdsec` and reads the `com.docker.compose.project.working_dir`/`.config_files` labels Compose stamps on it — no container name assumed. Falls back to checking `./docker-compose.yml`/`.yaml` in the current directory, then to just asking, exactly as if this detection didn't exist. |
| `wellness` / `check-ip [--json] [--exit-code] <ip>...` / `live-test <target-url>` | Which action to run — omit to get an interactive menu |
| `WIZARD_IMAGE` | Override the image to run (default `modem7/crowdsec-troubleshooter`) — useful for testing a locally-built image |
| `WIZARD_SKIP_PULL=1` | Skip the `docker pull` the wizard normally does before every run — needed when `WIZARD_IMAGE` points at a local-only tag that was never pushed to a registry |

The wizard always pulls the image fresh before running (unless
`WIZARD_SKIP_PULL=1`), so you're never silently testing against a stale
local copy. For the manual `docker run` route, `check_image_freshness.sh`
(tier 0, runs automatically, no flag needed) compares the commit your image
was actually built from against the latest on `master` and warns if you're
behind — see its own header comment for the one real caveat (a brief window
right after a push where the image hasn't finished publishing yet).

## Known placeholders — not fully implemented

Flagged clearly rather than silently dropped or presented with false
confidence. See `DESIGN.md` before touching these:

- **`check_capi.sh`** (tier 2) — whether CAPI/community-blocklist status is
  reachable via LAPI's HTTP API at all is unverified. Currently a no-op
  placeholder that says so.
- **`versioncheck/cve.sh`** — has no real CrowdSec-version-detection
  mechanism; takes a manual `CROWDSEC_VERSION_HINT` instead.

`test_appsec_probe.sh` (tier 2) used to be listed here too — its probe path
is now confirmed fixed (not per-install generated) and the check verifies
the resulting alert over LAPI. See `DESIGN.md`'s "Corrections made
mid-design" section.
