# Design notes

Condensed record of the architectural decisions behind this tool, including
a few corrections made along the way — kept here so the reasoning isn't lost
and doesn't need re-litigating later.

## Scope: CrowdSec-centric, not a three-way chain-walker

Early drafts of this tool tried to diagnose Traefik, CrowdSec, and
Cloudflare as three independent layers that might each decide to block a
request. That's wrong: only LAPI decides anything. Bouncers (Traefik plugin,
Cloudflare Worker, the firewall bouncer) authenticate with a simple API key
and can only *read* decisions — they have no independent judgment. So the
tool is built around LAPI as the single source of truth, with
Traefik/Cloudflare treated as "is this bouncer in sync" checks rather than
peer diagnostic layers.

## No `docker.sock`, ever

Querying host-level facts (is the `DOCKER-USER` iptables chain attached, is
a port published) initially seemed to require either `docker.sock` or host
networking + `NET_ADMIN`/`NET_RAW`. Neither is used. Instead:

- **`DOCKER-USER` chain evidence** comes from reading the firewall bouncer's
  own config and log file (read-only mounts) — the bouncer already needs
  `network_mode: host` + `NET_ADMIN`/`NET_RAW` to do its actual job, so this
  tool piggybacks on what it already reports rather than duplicating that
  privilege.
- **Port-exposure findings** come from reading a mounted `docker-compose.yml`
  as plain text, or from a heuristic on `CROWDSEC_LAPI_URL` itself. Neither
  can *confirm* something is reachable from the internet (that's a
  router/firewall fact no container can see) — they flag the underlying
  misconfiguration pattern instead, and say so explicitly rather than
  overclaiming.

## No `CAP_ADD`, anywhere

An early tier draft assumed a "network checks" tier would need `CAP_ADD`.
It doesn't — every check in this tool is a plain outbound HTTP call, which
needs zero Linux capabilities. `CAP_ADD` only matters for raw sockets or
touching the host's network stack directly, which this tool deliberately
avoids (see above). The two axes that actually matter are credential
strength (API key type) and file-mount access — not capabilities.

## Corrections made mid-design (kept here so they don't get re-made)

- **`/health` exists.** An early draft proposed probing `/v1/watchers/login`
  with a bogus payload to infer LAPI liveness without a credential. LAPI has
  a real, purpose-built, unauthenticated `/health` endpoint — use that
  instead, it's the documented mechanism.
- **Bouncer listing is database-only.** `cscli bouncers list` — including
  the self-reported Type/Version fields — was assumed to be reachable via
  LAPI's HTTP API with a machine credential. CrowdSec's own docs say
  otherwise: bouncer commands "interact directly with the database,"
  same as add/delete. This is NOT reachable over the network at any
  credential tier. Bouncer-type detection instead fingerprints the
  bouncer's own service endpoint directly (`GET /api/v1/ping` on the legacy
  ForwardAuth-style bouncer) — a completely different, and it turns out
  simpler, zero-credential mechanism.
- **The Traefik plugin bouncer has no separate service to probe.** It runs
  in-process inside Traefik. Positively confirming it (rather than just
  failing to find the legacy bouncer) means querying Traefik's own API —
  a genuinely separate integration surface from CrowdSec's LAPI. Originally
  kept in its own `checks/optional_traefik_api/` folder rather than
  bundled into the CrowdSec-specific checks, on the theory that a
  different integration surface deserved a different, opt-in home. That
  separation had a real cost nobody noticed until it was pointed out
  directly: `optional_traefik_api/` was never actually globbed by
  `troubleshoot.sh`'s tier0 sweep, so the plugin-bouncer check silently
  never ran for anyone, ever — `wizard.sh` happily collected
  `TRAEFIK_API_URL` and exported it into the container, but nothing
  downstream consumed it. Merged into `check_bouncer_type.sh` (tier0) so
  both bouncer types get the same automatic, always-attempted coverage —
  the plugin bouncer is CrowdSec's current recommended approach and
  deserves first-class detection, not a check nobody could actually reach.
- **`docker.sock:...:ro` is not the mitigation it looks like.** The `:ro`
  flag only stops a container rewriting the socket file itself — it does
  nothing to restrict which Docker API calls get made over that socket,
  since it's a Unix socket, not a regular file. Relevant to
  `check_compose_hardening.sh`'s docker.sock rule, and worth remembering
  generally.
- **CAPI status is still unverified; the AppSec probe path was, but no
  longer is.** `check_capi.sh` remains a clearly-flagged placeholder rather
  than either silently dropped or presented with false confidence. The
  AppSec probe path (`crowdsec-test-NtktlJHV4TfBSK3wvlhiOBnl`) was
  confirmed fixed and per-CrowdSec (not per-install generated) against
  `crowdsecurity/crowdsec-skill`'s own health-check reference, and
  `test_appsec_probe.sh` was rewritten to actually use it: both
  `crowdsecurity/http-generic-test` and `crowdsecurity/appsec-generic-test`
  are `remediation:false` "trigger" scenarios — they produce an alert, not
  a ban decision — so the check confirms via `GET /v1/alerts?scenario=...`
  rather than by looking for a block. That endpoint was verified (not
  assumed) two ways before writing any code against it: `pkg/apiserver/
  controllers/controller.go` confirms `GET /v1/alerts` sits behind the same
  machine-JWT `jwtAuth` tier as the `POST /v1/alerts` `test_live_block.sh`
  already used successfully, and `pkg/database/alertfilter.go`'s
  `case "scenario":` confirms the query param does an exact match on the
  alert's own scenario field server-side, not just a client-side struct tag
  that might not be honored. The check itself compares a baseline of
  existing matching-scenario alert ids against a post-probe poll (up to
  ~15s, the aggregation delay crowdsec-skill's docs describe) rather than
  filtering by a time window, since a `since=<duration>` filter would be
  exposed to clock skew between this container and the LAPI host that a
  baseline diff isn't.
- **Machine credentials file held a `.token` field that nothing ever
  produced.** `test_live_block.sh` originally read a ready-made bearer
  token straight out of the credentials file, but `cscli machines add
  --auto` only ever prints a login/password pair — there's no token to
  save at setup time. Fixed by storing login+password instead and having
  the script POST to `/v1/watchers/login` itself on every run to mint a
  fresh short-lived JWT, which also sidesteps the token-expiry problem a
  save-once approach would have hit a few hours after setup. Caught by a
  user pointing out the README's `live-test` example didn't even mount the
  credentials file into the container in the first place — the token/login
  mismatch was found while checking that report, not by reading the code
  cold.
- **`cscli machines add --auto` collides with crowdsec's own credentials
  file.** Fixing the `.token` issue above got the *shape* of the command
  right (login+password, not a token) but not the full picture: `cscli
  machines add <name> --auto` writes to `/etc/crowdsec/
  local_api_credentials.yaml` by default, and that file already exists on
  a running instance (crowdsec's own engine already uses it) — so the
  documented command failed with a real "credentials file already exists"
  error the moment a user actually tried it. The fix (`-f -`, print
  credentials to stdout instead of writing any file) was quoted directly
  from cscli's own error message, not guessed — the error text itself
  names `-f -` as the documented escape hatch. Caught by the user actually
  running the command against their live CrowdSec instance, not by
  reasoning about what `cscli` might do.
- **There is no `POST /v1/decisions`.** `test_live_block.sh` originally
  POSTed a bare decisions array straight to `/v1/decisions` to create the
  test ban — this had shipped unverified and failed the first time a real
  user ran it against a real LAPI, with `curl -f` swallowing the actual
  error body so all they saw was a useless generic "check your
  credentials" message. Traced against `crowdsecurity/crowdsec`'s actual
  Go source rather than guessing further
  (`pkg/apiclient/decisions_service.go`,
  `cmd/crowdsec-cli/clidecision/decisions.go`): that route is GET
  (list)/DELETE (remove) only. `cscli decisions add` doesn't call any such
  endpoint either — it builds a full synthetic `Alert` with the decision
  embedded and POSTs that to `/v1/alerts`, success is `201`, not `200`.
  Fixed by matching `models.Alert`/`models.Decision`'s actual required
  fields exactly, confirmed against the real struct definitions, not
  guessed at. Same lesson as the bouncer-listing correction above, learned
  again the expensive way: verify the real API surface before writing a
  request against it, even when the shape looks obvious.
- **`docker inspect --format`'s missing-label rendering depends on the
  template syntax used, not just on the label being absent.** While
  combining two separate `docker inspect` calls into one (same container,
  two labels, no reason to round-trip the daemon twice — see
  `wizard.sh`'s `detect_crowdsec_compose_file()`), verified the combined
  `--format` template against a real running container before relying on
  it, which surfaced something the *existing* code had already gotten
  subtly wrong: a label accessed via `{{ index .Config.Labels "..." }}`
  renders as an **empty string** when absent, not the `"<no value>"` text
  dot-notation (`{{ .Config.Labels.Foo }}`) would produce. The existing
  `"<no value>"` sentinel check was therefore already dead code against
  real Docker output — harmless only because the accompanying `-z` check
  happens to catch the same case correctly. Left both checks in place
  (not a behavior change to make while doing an unrelated optimization)
  but documented here so it isn't mistaken for intentional defensive
  coverage later.

## Why no daemon mode

See README. Short version: the only real argument for one (continuous
monitoring) is already served by a scheduled one-shot run, and a daemon
means a machine credential sitting live indefinitely, which undoes the
credential-hygiene design of everything else in this tool.

## Why wizard.sh runs on the host, not inside the container

Every credential-collection UX up to this point assumed the user would
type `-e CROWDSEC_LAPI_URL=...` by hand each run, or read it from their own
shell history/scripts. That gets old fast, especially for
`CROWDSEC_MACHINE_CREDENTIALS_FILE`, which also needs a `-v` mount most
people forget (see the earlier corrections-list entry on that). The fix
looks obvious in hindsight: prompt once, save the answers, reuse them next
time. But it can't be *inside* `troubleshoot.sh` or the image at all — a
`docker run --rm` container has no persistent filesystem across
invocations, and no TTY unless `-it` is explicitly passed, which nothing
in the documented usage does. Both requirements (persist a file across
runs, prompt interactively) can only be satisfied by something that runs
*before* `docker run` is invoked, on the host itself. `wizard.sh` is
therefore a separate, host-executed, Linux-only script, not something
`COPY`'d into the Dockerfile — it builds the `docker run` invocation and
`exec`s it, rather than being run by it. Its docker-compose parsing is
scoped the same way as `check_lapi_url_scope.sh`'s heuristics: best-effort
regex/awk over YAML, never claimed as authoritative, always overridable at
the prompt it feeds into.

## Known-issues KB as data, not more check scripts

Researching common CrowdSec/Traefik problems (top GitHub issues across
`crowdsecurity/crowdsec`, `crowdsecurity/cs-firewall-bouncer`, and
`maxlerebourg/crowdsec-bouncer-traefik-plugin`) turned up far more
Docker-relevant, not-yet-covered gotchas than would fit as actual checks —
most of them (upstream version regressions, nftables internals, "which
release broke this") are things this tool has no reliable, credential-free
way to detect. They're reference material for a human reading the output,
not something a check script can assert pass/fail on. Rather than growing
every check script with more string literals to cover cases it can't
actually test for, they live in `lib/known_issues.sh` as plain data — an
associative array of id → title/component/symptom/fix/link, browsable via
`troubleshoot.sh issues`. The links are plain text for the user to read or
copy elsewhere — this tool never dereferences them itself, so it works
the same whether or not the host it's running on can actually reach them.

A check pointing at *another script in this tool* instead of an actual
resolution isn't a resolution — it just relocates the same question.
`check_bouncer_type.sh` told the user CrowdSec's docs "now recommend the
Traefik plugin bouncer instead," with no link, which (a) gave no way to
actually act on it, and (b) attributed the recommendation to CrowdSec's
own docs without that having been verified — searching `docs.crowdsec.net`
directly turned up no such explicit claim; the real, citable source turned
out to be the plugin's own README "About" section explaining why it
replaced the ForwardAuth architecture. Fixed by adding a `kb_hint <id>`
helper that a check can call to print a real, link-checked resolution
straight from `lib/known_issues.sh` inline in its own OK/WARN/CRIT output —
see `traefik-legacy-forwardauth-vs-plugin` in that file and its use in
`check_bouncer_type.sh`. Every link in the KB is verified to actually
resolve before being added, not just assumed to still be live from when it
was found.

Two decisions worth recording:
- **Pure bash, not JSON+jq.** `jq` is a hard dependency elsewhere in this
  tool (`require_jq`), but the KB itself has no reason to need it — a
  bash associative array needs no parser at all.
- **Sourced lazily, and gated before `capability_check.sh`, not after.**
  `troubleshoot.sh` originally sourced `capability_check.sh` first,
  always — which hard-fails without `CROWDSEC_LAPI_URL` by design ("nothing
  in this tool is meaningful without it"). That stopped being true the
  moment `issues` existed: a KB lookup is meaningful with zero
  credentials and zero network access, which is the entire point of
  shipping it inside the image for use on a restricted network. Caught
  before it shipped by actually running `troubleshoot.sh issues` with a
  clean env rather than just reading the dispatch logic — it failed
  demanding a LAPI URL it never needed. Fixed by special-casing `issues`
  before `capability_check.sh` is even sourced, not by relaxing that
  script's hard-fail (which is still correct for every other action).
- **`declare -gA`, not `declare -A`, for the data array.** Sourcing a file
  that does `declare -A FOO=(...)` from inside a shell function (a bats
  `setup()`, or any future non-top-level caller) makes `FOO` local to that
  function under bash's scoping rules — it silently vanishes the moment
  the function returns, and lookups afterward fail in a confusing way
  (`set -u` turns a hyphenated missing-array-key lookup into an "unbound
  variable" error naming an unrelated word from the key, not the actual
  missing-array problem). Caught by `known_issues.bats` sourcing the file
  from its own `setup()` — exactly the scenario this would otherwise only
  surface for whoever next tried to source this file from a function
  rather than top-level `troubleshoot.sh`.

## check_hub_update_cron.sh always prints, doesn't skip()

Every other optional check in this tool uses the 🔒 `skip()` pattern when
its input isn't configured — a locked-looking block deferred to the
"Optional checks" footer, since those checks genuinely don't apply to
everyone (no Traefik in the stack means the Traefik checks are noise, not
advice). The `cscli hub update && cscli hub upgrade` cron recommendation
is different in kind: it's universally relevant CrowdSec operational
advice, true for every installation regardless of what else is configured.
Burying it in the same footer as setup-specific optional integrations
would make it easy to miss the one recommendation that applies to
literally everyone. So it always prints a plain `info` line, tier0, no
mount required — and only upgrades to an actual confirmed/missing finding
if a crontab happens to be mounted, same optional-enhancement shape as
every other tier3 check, just without the hard gate on doing anything at
all.

Also added `check_ban_stats.sh` (tier1) alongside it: unlike `check-ip`,
it needs no argument (`GET /v1/decisions` with no filter, same read path,
same credential), so it's the one tier1 check that can safely join the
automatic sweep once a bouncer key is present, rather than staying a named
action. `run_checks_grouped()` in `troubleshoot.sh` was generalized to
accept a single file as well as a directory to support this without
duplicating its grouping/skip-deferral logic.

## Why `blocklist-check` stops at the list

It checks what a firewall would fetch, not what the firewall loaded or whether
its rules block. Those need the firewall's admin login, a far bigger
credential than anything else here, and differ per product.

## Why `check-ip` reads both decisions and alerts

`/v1/decisions` (bouncer key) answers "is it banned now" but knows nothing
about the request. `/v1/alerts` (machine JWT) holds the events, so it adds
the service, client, paths and history. Two things found in CrowdSec 1.8.3
source shaped the query: the `ip=` filter only matches alerts that have a
decision, and a community blocklist alert holds thousands of decisions, so
it is excluded with `include_capi=false`. Without a bouncer key the check
therefore cannot see community or list bans, and says so instead of
printing "not banned". Path, user agent and host are chosen by the client,
so control characters are stripped, query strings removed and token-like
path segments masked.

Checked against a real CrowdSec 1.8.3 (`tests/e2e/`): a manual ban has an
alert with no events, so manual and list bans show no request detail; the
decisions list leaves simulated decisions out, so they come from the alerts;
allowlists are readable with a machine JWT only (a bouncer key gets 401).

A challenged client has no alert until it overflows the scenario's bucket, so
only the Traefik access log shows it. Traefik records the challenge page as a
`200` with `OriginStatus` 0 and no service URL, in both formats (checked with
Traefik 3.8.3 and the bouncer plugin 1.8.5). Other middlewares can produce
the same shape, which is why the output says "likely".

Exit code 3 for "banned" is opt-in (`--exit-code`, `--json`) so that scripts
that treat non-zero as failure keep working.

## Why no init system (s6/tini/dumb-init)

Considered when the question of signal handling for `test_live_block.sh`'s
cleanup trap came up. s6-overlay specifically is for supervising *multiple*
long-running processes in one container — overkill for a single-process
one-shot tool, and it doesn't even solve the actual problem here.

The real problem: `troubleshoot.sh` runs as PID 1 in the container, and
Linux gives PID 1 special treatment — any signal without an explicitly
installed handler is silently ignored by the kernel. A bare `trap cleanup
EXIT` (verified empirically to work fine for a normal, non-PID-1 process)
may not count as an explicit SIGTERM handler in a PID-1 context, meaning
`docker stop` could be ignored until the grace period expires and SIGKILL
forces it — skipping cleanup of the test ban entirely, and SIGKILL can't be
trapped by anything regardless of what supervises the process.

The actual fix costs nothing: `trap cleanup EXIT SIGTERM SIGINT` — naming
the signals explicitly is what makes it a real handler. No tini, no
dumb-init, no s6, no image size or dependency cost. See
`checks/tier2_machine/test_live_block.sh`.
