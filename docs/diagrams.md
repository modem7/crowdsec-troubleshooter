# Diagrams

Three diagrams of how the troubleshooter works, with the evidence behind each
edge. Every line reference is to the files in this repo at the time of writing.

## Credential tiers

![Layer stack of the four credential tiers: tier 0 needs only CROWDSEC_LAPI_URL, tier 1 adds a bouncer key, tier 2 a machine credential, tier 3 read-only host mounts, with the checks each tier runs.](./diagrams/credential-tiers.svg)

The tool detects what it can use from environment variables and mounts, then
runs every check up to that tier. Tier 0 needs only `CROWDSEC_LAPI_URL`. Each
higher tier adds one credential and unlocks more checks. Auto-detection stops
at tier 2; tier 3 runs only when asked with `--tier 3`.

| Claim | Evidence |
|---|---|
| Tier flags come from env vars and files | `capability_check.sh:25-35` |
| Tier 3 flags come from fixed `/mnt/...` paths | `capability_check.sh:40-44` |
| Auto-detect reaches tier 2 at most | `capability_check.sh:50-55` |
| Tier 3 runs only for `--tier 3` | `troubleshoot.sh:144` |
| Checks per tier | `checks/tier0_no_credential/`, `tier1_bouncer_key/`, `tier2_machine/`, `tier3_mounted/` |
| A locked check calls `skip()` | `lib/common.sh:36`, each check's gating `if` |

## How one run dispatches

![Flowchart of troubleshoot.sh: the issues shortcut prints the offline knowledge base; otherwise capability detection runs, then either one named action or the tier sweep, and each check either prints results or calls skip().](./diagrams/run-dispatch.svg)

`troubleshoot.sh` handles `issues` first because it needs no network or
credential. Apart from `blocklist-check` (below), everything else goes through capability detection, which exits 1
only when `CROWDSEC_LAPI_URL` is unset. A named action (`check-ip`,
`live-test`, `appsec-test`, `setup`) runs one script; otherwise the tier sweep
runs. Each check prints a result or, without its credential, a `skip()` block.
`blocklist-check`, not drawn, leaves before capability detection the way
`issues` does (`troubleshoot.sh:29-33`): it needs only a list URL, plus the
bouncer key to compare.

| Edge | Evidence |
|---|---|
| start → `issues?`; yes → offline KB, exit | `troubleshoot.sh:18-27` |
| no → capability detection | `troubleshoot.sh:35` |
| detection → exit 1 when URL unset | `capability_check.sh:17-20` |
| detection → named action? | `troubleshoot.sh:42-62` |
| yes → run one check | `troubleshoot.sh:46-56`, `146-157` |
| no → run tiers 0 to N | `troubleshoot.sh:132-146` |
| tier run → each check | `troubleshoot.sh:77-106` |
| check → credential gate → results or `skip()` | e.g. `checks/tier1_bouncer_key/check_ip.sh:46-59` |
| all paths → exit | dashed in the diagram: the KB branch exits 0 (`troubleshoot.sh:26`); the others are shown as converging, inferred from the script ending |

## What the container talks to

![Architecture diagram: the run-once troubleshooter container makes outbound HTTP calls to CrowdSec LAPI, Traefik, the target service, GitHub's API and an IP-echo service, and reads read-only host files.](./diagrams/what-it-talks-to.svg)

The container is `docker run --rm`, unprivileged, with no `docker.sock`. It
makes outbound HTTP requests and reads files mounted read-only. LAPI is the
only required peer (`blocklist-check` needs only the list URL); the rest are optional and switched on by env vars or
mounts.

| Edge | Evidence |
|---|---|
| → CrowdSec LAPI (`/health`, `/v1/...`) | `check_lapi_alive.sh:13`, `check_ip.sh:133, 223, 233`, `test_live_block.sh:51-107` |
| → Traefik API and legacy bouncer ping | `check_bouncer_type.sh:42`, `:49` |
| → host files, read-only | `capability_check.sh:40-44`, `FLAGS.md:212-217`, `check_ip.sh:165` |
| → blocklist URL (`blocklist-check`, not drawn) | `check_blocklist.sh` |
| → target service | `test_live_block.sh:120`, `test_appsec_probe.sh:88` |
| → GitHub API (image freshness) | `check_image_freshness.sh:30,37` |
| → IP-echo service (public IP) | `test_live_block.sh:62` |
| no `docker.sock`, no daemon | `DESIGN.md` ("No `docker.sock`, ever"), `CLAUDE.md` ground rules |
