#!/usr/bin/env bash
# check_ip.sh — Tier 1, needs a dedicated read-only bouncer key. A tier 2
# machine credential, if present, adds what only alerts know: which service,
# which client, which requests and when.
#
# THE BLOCK CHECKER. User supplies an IP, gets a plain-English answer.
# "Is it banned now" comes from GET /v1/decisions?ip=<ip> with X-Api-Key, the
# same read path every real bouncer uses. The detail and the history come from
# GET /v1/alerts?ip=<ip> with a machine JWT. Scenario names fall back to the
# raw name for anything not in the lookup table below.
#
# Everything read from an alert's events is text the *client* chose (path,
# user agent), so it is stripped of control characters before printing, and
# query strings are dropped because they carry session tokens.

set -uo pipefail
# shellcheck source=../../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"
# shellcheck source=../../lib/known_issues.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/known_issues.sh"
require_jq

usage() { echo "Usage: check_ip.sh <ip-address>"; exit 2; }
IP="${1:-}"
[[ -z "$IP" ]] && usage
# The value goes into a URL and into printed commands.
[[ "$IP" =~ ^[0-9A-Fa-f.:]+$ ]] || { crit "Not an IP address"; exit 2; }

HAS_KEY="${HAS_BOUNCER_KEY:-false}"
HAS_MACHINE="${HAS_MACHINE_CREDS:-false}"

if [[ "$HAS_KEY" != true && "$HAS_MACHINE" != true ]]; then
  skip "Checking a specific IP's ban status (the block checker)" \
    "Ban decisions are private to your server — CrowdSec won't hand them out to anyone who asks, so this needs its own small, read-only key. It can only read the ban list, nothing else." \
    "Run on your CrowdSec server: docker exec crowdsec cscli bouncers add troubleshooter-readonly — then set CROWDSEC_LAPI_KEY to the key it prints" \
    "Run on your CrowdSec server: docker exec crowdsec cscli bouncers delete troubleshooter-readonly — then unset CROWDSEC_LAPI_KEY"
  exit 0
fi

# Small, non-exhaustive lookup table — falls back to the raw scenario name
# for anything not listed here, never hides it.
translate_scenario() {
  case "$1" in
    *appsec-bot-challenge*) echo "failed the AppSec bot challenge" ;;
    *http-probing*)        echo "scanning for vulnerabilities" ;;
    *http-crawl-non_statics*) echo "aggressive/non-standard crawling" ;;
    *http-bad-user-agent*) echo "known malicious user agent" ;;
    *http-sensitive-files*) echo "probing for sensitive files (.env, .git, etc.)" ;;
    *ssh-bf*)               echo "repeated failed SSH logins" ;;
    *http-dos*)             echo "excessive request rate (possible DoS)" ;;
    *) echo "" ;;
  esac
}

translate_origin() {
  case "$1" in
    crowdsec) echo "detected by this CrowdSec instance" ;;
    CAPI)     echo "community blocklist (shared threat intelligence)" ;;
    lists)    echo "subscribed blocklist" ;;
    cscli)    echo "manually added" ;;
    *)        echo "$1" ;;
  esac
}

describe_scenario() {
  local friendly
  friendly="$(translate_scenario "$1")"
  if [[ -n "$friendly" ]]; then
    echo "${friendly} (${1})"
  else
    echo "$1"
  fi
}

row() { printf '   %-10s%s\n' "$1" "$2"; }

# The header goes in on stdin so the key or token never shows up in `ps`.
# curl -f treats a redirect as success, so also insist on a list (or null).
lapi_list() {
  local body
  body="$(curl -fsS --connect-timeout 5 --max-time 10 -H @- "${CROWDSEC_LAPI_URL}${1}" <<<"$2" 2>/dev/null)" || return 1
  [[ -n "$body" ]] || return 1
  jq -ce 'if . == null then [] elif type == "array" then . else empty end' <<<"$body" 2>/dev/null
}

# Shared jq: printable, one line, and no bidi or zero-width trickery.
JQ_CLEAN='def clean: tostring | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]"; "");'

# ---- fetch -----------------------------------------------------------------

decisions='[]'
if [[ "$HAS_KEY" == true ]]; then
  if ! decisions="$(lapi_list "/v1/decisions?ip=${IP}" "X-Api-Key: ${CROWDSEC_LAPI_KEY}")"; then
    crit "Couldn't reach LAPI for a ban answer on ${IP} — check CROWDSEC_LAPI_URL (no redirects), that
CROWDSEC_LAPI_KEY is still valid, and that the address is real"
    exit 1
  fi
fi

# include_capi=false: a community blocklist alert holds thousands of
# decisions, and has no request detail to show anyway.
alerts='[]'
have_alerts=false
if [[ "$HAS_MACHINE" == true ]]; then
  token="$(jq -c '{machine_id: .login, password: .password}' "$CROWDSEC_MACHINE_CREDENTIALS_FILE" 2>/dev/null \
    | curl -fsS --connect-timeout 5 --max-time 10 -H "Content-Type: application/json" -d @- \
      "${CROWDSEC_LAPI_URL}/v1/watchers/login" 2>/dev/null | jq -r '.token // empty' 2>/dev/null)"
  if [[ -n "$token" ]] && alerts="$(lapi_list "/v1/alerts?ip=${IP}&include_capi=false" "Authorization: Bearer ${token}")"; then
    have_alerts=true
  else
    alerts='[]'
    warn "Couldn't read alerts with the machine credential — check it with: docker exec crowdsec cscli machines list"
    [[ "$HAS_KEY" == true ]] || exit 1
  fi
fi

# Without a bouncer key, "active" comes from the alerts' own decisions: an
# expired decision has a negative remaining duration.
if [[ "$HAS_KEY" != true ]]; then
  # An alert can carry decisions for other addresses: keep this IP and ranges.
  decisions="$(jq -c --arg ip "$IP" '[.[].decisions[]?
    | select((.duration // "-") | startswith("-") | not)
    | select(.value == $ip or .scope == "Range")]' <<<"$alerts")"
fi

# ---- report ----------------------------------------------------------------

# Fields of one alert, one per line: service, client, requests, window.
alert_fields() {
  jq -r "$JQ_CLEAN"'
    def ev($k): [.events[]?.meta[]? | select(.key == $k) | .value | clean | select(. != "")];
    def ctx($k): [.meta[]? | select(.key == $k) | .value | (fromjson? // .) | if type == "array" then .[] else . end | clean];
    def first_of(a): (a | .[0]) // "";
    # Cut at a query, fragment or path parameter, encoded or not.
    def path: sub("([?#;]|%3[fFbB]|%23).*$"; "?<removed>") | .[0:80];
    (ev("target_host") + ev("target_fqdn") + ev("traefik_router_name") + ctx("target_host") + ctx("target_fqdn")) as $host
    | (first_of(ev("service"))) as $svc
    | (ev("target_host") + ev("target_fqdn") + ctx("target_host") + ctx("target_fqdn")) as $fqdn
    | (ev("target_uri") + ev("http_path") + ctx("target_uri") | map(path) | unique) as $paths
    | [
        ((($host | .[0]) // $svc) + (if $svc == "appsec" and ($host | length) > 0 then " (AppSec component)" else "" end)),
        first_of(ev("http_user_agent") + ctx("user_agent") + ev("target_user")),
        ((($paths[0:5] | join(", ")) + (if ($paths | length) > 5 then " and \(($paths | length) - 5) more" else "" end))
          + (if ($paths | length) > 0 then "; " else "" end) + "\(.events_count // 0) events"),
        "\(.start_at // "unknown") to \(.stop_at // "unknown")",
        ($fqdn | .[0]) // ""
      ]
    | .[] | clean' <<<"$1"
}

bot_challenge_hint() {
  local host="$1"
  [[ "$host" =~ ^[A-Za-z0-9.:-]+$ ]] || host="app.example.com"
  info "The client was sent a JavaScript bot challenge and did not solve it. If you recognise
it (desktop apps, scripts and API clients cannot solve one), this is a false positive.
To skip only the challenge for that host, add an appsec-config and list its name
under appsec_configs in your acquisition file:
  name: custom/appsec-bot-challenge-exempt
  inband:
    pre_eval:
      - filter: req.Host == \"${host}\"
        apply:
          - ExemptFromChallenge(\"non-browser-clients\")"
  kb_hint appsec-bot-challenge-native-clients
}

echo ""
echo "Checking IP: ${IP}"
case "${IP,,}" in
  10.*|192.168.*|127.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|fd*|fc*)
    info "${IP} is a private address: check which proxy or LAN client it stands for" ;;
  100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*)
    info "${IP} is in 100.64.0.0/10, used by carrier NAT and Tailscale" ;;
esac
echo ""

active="$(jq 'length' <<<"$decisions" 2>/dev/null)"
active="${active:-0}"
challenge_host=""
challenged=false

for (( i = 0; i < active; i++ )); do
  decision="$(jq -c ".[$i]" <<<"$decisions")"
  # \x1f, not tab: read collapses empty tab-separated fields.
  IFS=$'\x1f' read -r scenario origin duration simulated id scope value < <(jq -r "$JQ_CLEAN"'
    [.scenario // "unknown", .origin // "unknown", .duration // "unknown", .simulated // false,
     .id // 0, .scope // "Ip", .value // ""] | map(clean) | join("\u001f")' <<<"$decision")
  [[ "$id" =~ ^[0-9]+$ ]] || id=0
  alert="$(jq -c --argjson id "$id" 'first(.[] | select(any(.decisions[]?; .id == $id))) // empty' <<<"$alerts")"

  warn "This IP is currently banned"
  if [[ -n "$value" && "$value" != "$IP" ]]; then
    row "Covers" "banned as ${scope} ${value}; unblocking lifts it for every address in it"
  fi
  [[ "$simulated" == true ]] && row "Note" "simulation mode: this decision does not block traffic"
  if [[ -n "$alert" ]]; then
    { read -r service; read -r client; read -r requests; read -r window; read -r host; } < <(alert_fields "$alert")
    row "Service" "${service:-unknown}"
  fi
  row "Why" "$(describe_scenario "$scenario")"
  row "Source" "$(translate_origin "$origin")"
  if [[ -n "$alert" ]]; then
    row "Client" "${client:-unknown}"
    row "Requests" "$requests"
    row "When" "$window"
  elif [[ "$origin" == CAPI || "$origin" == lists || "$origin" == cscli ]]; then
    row "Detail" "none: this ban did not come from a request to one of your services"
  fi
  row "Ban left" "$duration"
  echo ""

  if [[ "$scenario" == *appsec-bot-challenge* ]]; then
    challenged=true
    [[ -n "$alert" ]] && challenge_host="$host"
  fi
done

# Alerts whose decisions are not among the active ones.
past="$(jq -r --argjson active "$decisions" "$JQ_CLEAN"'
  [$active[].id] as $ids
  | .[] | select(any(.decisions[]?; .id as $d | $ids | index($d)) | not)
  | "   \(.start_at // "unknown")  \(.scenario // "unknown")" | clean' <<<"$alerts")"

if (( active == 0 )); then
  if [[ "$HAS_KEY" != true ]]; then
    info "No active local ban. Community and list bans need CROWDSEC_LAPI_KEY to be checked"
  elif [[ -n "$past" ]]; then
    ok "This IP is not currently banned, but has past alerts"
  else
    ok "This IP is not currently banned"
  fi
fi

if [[ -n "$past" ]]; then
  echo "Past alerts (newest first):"
  printf '%s\n' "$past"
  echo ""
fi

if [[ "$have_alerts" != true && "$HAS_MACHINE" != true ]]; then
  info "For the service, client, requests and past bans, add a machine credential
(CROWDSEC_MACHINE_CREDENTIALS_FILE): it can read alerts, which this key cannot"
fi

[[ "$challenged" == true ]] && bot_challenge_hint "$challenge_host"

if (( active > 0 )); then
  info "To unblock: docker exec crowdsec cscli decisions delete --ip ${IP}
Run it on your CrowdSec server: the read-only bouncer key cannot delete decisions."
fi
exit 0
