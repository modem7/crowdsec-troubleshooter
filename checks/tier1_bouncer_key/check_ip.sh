#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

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
# query strings and token-like path segments are dropped because they carry
# session tokens.
#
# Exit code: 0, or 1 when a LAPI lookup failed. With --json or --exit-code:
# 3 when any IP is banned, 1 when one could not be checked (2 is a usage error).

set -uo pipefail
# shellcheck source=../../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"
# shellcheck source=../../lib/known_issues.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/known_issues.sh"
require_jq

usage() { echo "Usage: check_ip.sh [--json] [--exit-code] <ip-address>..."; exit 2; }
JSON=false
CODES=false
IPS=()
for arg in "$@"; do
  case "$arg" in
    --json) JSON=true; CODES=true ;;
    --exit-code) CODES=true ;;
    # The value goes into a URL and into printed commands.
    *) [[ "$arg" =~ ^[0-9A-Fa-f.:]+$ ]] || { crit "Not an IP address" >&2; usage >&2; }
       IPS+=("${arg,,}") ;;
  esac
done
(( ${#IPS[@]} > 0 )) || usage

HAS_KEY="${HAS_BOUNCER_KEY:-false}"
HAS_MACHINE="${HAS_MACHINE_CREDS:-false}"
ACCESS_LOG="${TRAEFIK_ACCESS_LOG_PATH:-/mnt/traefik/access.log}"

if [[ "$HAS_KEY" != true && "$HAS_MACHINE" != true ]]; then
  if [[ "$JSON" == true ]]; then
    printf '%s\n' "${IPS[@]}" | jq -R '{ip: ., status: "unknown", errors: ["no credential configured"]}' | jq -s '{results: .}'
    exit 1
  fi
  skip "Checking a specific IP's ban status (the block checker)" \
    "Ban decisions are private to your server — CrowdSec won't hand them out to anyone who asks, so this needs its own small, read-only key. It can only read the ban list, nothing else." \
    "Run on your CrowdSec server: docker exec crowdsec cscli bouncers add troubleshooter-readonly — then set CROWDSEC_LAPI_KEY to the key it prints" \
    "Run on your CrowdSec server: docker exec crowdsec cscli bouncers delete troubleshooter-readonly — then unset CROWDSEC_LAPI_KEY"
  [[ "$CODES" == true ]] && exit 1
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

# Shared jq: printable, one line, and no bidi or zero-width trickery. `path`
# cuts at a query, fragment or path parameter (encoded or not), then masks the
# segments that look like a token: JWTs, UUIDs, long hex, long mixed strings.
JQ_CLEAN='def clean: tostring | gsub("[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]"; "");
def secretish: (test("^[0-9a-fA-F-]{16,}$") and test("[0-9]"))
  or (test("^[0-9a-fA-F]{12,}$") and test("[0-9]") and test("[A-Fa-f]"))
  or (length >= 16 and test("[0-9]") and test("[A-Za-z]")
      and (test("^([a-z]+|[0-9]+)([-_]([a-z]+|[0-9]+))*$"; "i") | not));
def mask: if test("^eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$") or ([splits("\\.")] | any(secretish))
  then "<removed>" else . end;
def path: . as $p | sub("([?#;]|%3[fFbB]|%23).*$"; "") as $base
  | (($base | split("/") | map(mask) | join("/")) + (if $base != $p then "?<removed>" else "" end)) | .[0:80];
# Free text (user agent, ban reason): the same masking, word by word.
def scrub: gsub("\\?[^ )]*=[^ )]*"; "?<removed>") | gsub("(?<w>[^ /=:;,&()?#<>\"]+)"; .w | mask);'

# ---- login, once for every IP ----------------------------------------------

token=""
if [[ "$HAS_MACHINE" == true ]]; then
  token="$(jq -c '{machine_id: .login, password: .password}' "$CROWDSEC_MACHINE_CREDENTIALS_FILE" 2>/dev/null \
    | curl -fsS --connect-timeout 5 --max-time 10 -H "Content-Type: application/json" -d @- \
      "${CROWDSEC_LAPI_URL}/v1/watchers/login" 2>/dev/null | jq -r '.token // empty' 2>/dev/null)"
fi

# Server-side allowlists only (cscli allowlists), not parser whitelists.
# Prints true or false, then the reason. Fails on a LAPI without the endpoint.
allowlist_check() {
  local body
  body="$(curl -fsS --connect-timeout 5 --max-time 10 -H @- "${CROWDSEC_LAPI_URL}/v1/allowlists/check/${1}" \
    <<<"Authorization: Bearer ${token}" 2>/dev/null)" || return 1
  jq -er "$JQ_CLEAN"'
    if type == "object" then (.allowlisted // false | tostring), (.reason // "" | clean | scrub) else empty end' <<<"$body" 2>/dev/null
}

# ---- report ----------------------------------------------------------------

# The request detail of one alert, as JSON.
alert_info() {
  jq -c "$JQ_CLEAN"'
    def ev($k): [.events[]?.meta[]? | select(.key == $k) | .value | clean | select(. != "")];
    def ctx($k): [.meta[]? | select(.key == $k) | .value | (fromjson? // .) | if type == "array" then .[] else . end | clean];
    def first_of(a): (a | .[0]) // "";
    (ev("target_host") + ev("target_fqdn") + ev("traefik_router_name") + ctx("target_host") + ctx("target_fqdn")) as $host
    | (first_of(ev("service"))) as $svc
    | {
        service: ((($host | .[0]) // $svc) + (if $svc == "appsec" and ($host | length) > 0 then " (AppSec component)" else "" end) | clean),
        client: (first_of(ev("http_user_agent") + ctx("user_agent") + ev("target_user")) | scrub),
        requests: (ev("target_uri") + ev("http_path") + ctx("target_uri") | map(path) | unique),
        events_count: (.events_count // 0),
        start: (.start_at // "unknown" | clean),
        stop: (.stop_at // "unknown" | clean),
        host: (ev("target_host") + ev("target_fqdn") + ctx("target_host") + ctx("target_fqdn") | .[0] // "")
      }' <<<"$1"
}

# Challenge traffic for one IP in the Traefik access log (JSON or common
# format). "certain": the browser fetched or posted the challenge's own paths.
# "likely": a 200 that never reached a backend, which is what the challenge
# page looks like — a client without JavaScript leaves nothing else.
challenge_log() {
  { grep -iF -- "$1" "$ACCESS_LOG" 2>/dev/null || true; } | tail -n 20000 | jq -cRn --arg ip "$1" "$JQ_CLEAN"'
    def parse:
      (fromjson? | select(type == "object")
        | {ip: .ClientHost, time: (.StartUTC // .time // ""), path: (.RequestPath // ""),
           status: .DownstreamStatus, router: (.RouterName // ""),
           backend: (.ServiceURL != null or (.OriginStatus // 0) != 0)})
      // (capture("^(?<ip>\\S+) \\S+ \\S+ \\[(?<time>[^\\]]+)\\] \"\\S+ (?<path>[^ \"]*)[^\"]*\" (?<status>[0-9]+) .* [0-9]+ \"(?<router>[^\"]*)\" (?<svc>\"[^\"]*\"|-) [0-9]+ms$")
        | {ip, time, path, status: (.status | tonumber), router, backend: (.svc != "-" and .svc != "\"-\"")});
    [inputs | parse | select(((.ip // "") | ascii_downcase) == $ip)
      | .kind = (if (.path | startswith("/crowdsec-internal/challenge/")) then "certain"
                 elif .status == 200 and (.backend | not) and (.router | IN("", "-") | not)
                      and (.router | endswith("@internal") | not) then "likely"
                 elif .backend then "served"
                 else empty end)]
    | {certain: (map(select(.kind == "certain")) | length),
       likely: (map(select(.kind == "likely")) | length),
       last: (([.[] | select(.kind != "served")] | last | .time // "") | clean),
       passed: ((map(.kind) | [index("certain"), index("likely")] | map(select(. != null)) | min) as $first
                | if $first == null then false else (.[$first:] | any(.kind == "served")) end),
       paths: (map(select(.kind != "served") | .path | clean | path) | unique | .[0:5])}'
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

# Prints the report for one IP and sets RESULT to the same facts as JSON.
check_one() {
  local IP="$1"
  local decisions='[]' alerts='[]' have_alerts=false errors='[]' found='[]'
  local allowlisted=null allow_reason="" challenges=null status address=""
  local active past_json past challenge_host="" challenged=false host i
  local decision scenario origin duration simulated id scope value type alert detail service client requests window

  echo ""
  echo "Checking IP: ${IP}"
  case "${IP,,}" in
    10.*|192.168.*|127.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|fd*|fc*)
      address=private
      info "${IP} is a private address: check which proxy or LAN client it stands for" ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*)
      address=cgnat
      info "${IP} is in 100.64.0.0/10, used by carrier NAT and Tailscale" ;;
  esac

  if [[ "$HAS_KEY" == true ]]; then
    if ! decisions="$(lapi_list "/v1/decisions?ip=${IP}" "X-Api-Key: ${CROWDSEC_LAPI_KEY}")"; then
      crit "Couldn't reach LAPI for a ban answer on ${IP} — check CROWDSEC_LAPI_URL (no redirects), that
CROWDSEC_LAPI_KEY is still valid, and that the address is real"
      RESULT="$(jq -nc --arg ip "$IP" '{ip: $ip, status: "unknown", errors: ["no ban answer from LAPI"]}')"
      return
    fi
  fi

  # include_capi=false: a community blocklist alert holds thousands of
  # decisions, and has no request detail to show anyway.
  if [[ -n "$token" ]] && alerts="$(lapi_list "/v1/alerts?ip=${IP}&include_capi=false" "Authorization: Bearer ${token}")"; then
    have_alerts=true
  else
    alerts='[]'
    if [[ "$HAS_MACHINE" == true ]]; then
      warn "Couldn't read alerts with the machine credential — check it with: docker exec crowdsec cscli machines list"
      errors='["could not read alerts"]'
      if [[ "$HAS_KEY" != true ]]; then
        RESULT="$(jq -nc --arg ip "$IP" --argjson errors "$errors" '{ip: $ip, status: "unknown", errors: $errors}')"
        return
      fi
    fi
  fi

  # An alert can carry decisions for other addresses: keep this IP and ranges.
  # An expired decision has a negative remaining duration. Without a bouncer key
  # these are the only source. With one they add simulated decisions, which the
  # decisions list leaves out.
  decisions="$(jq -c --arg ip "$IP" --argjson have "$decisions" --argjson key "$HAS_KEY" '
    [.[].decisions[]?
      | select((.duration // "-") | startswith("-") | not)
      | select(((.value // "") | ascii_downcase) == $ip or .scope == "Range")
      | select(($key | not) or .simulated == true)] as $extra
    | ($have | map(.id)) as $ids
    | $have + [$extra[] | select(.id as $i | $ids | index($i) | not)]' <<<"$alerts")"

  if [[ -n "$token" ]]; then
    local answer
    if answer="$(allowlist_check "$IP")"; then
      { read -r allowlisted; read -r allow_reason; } <<<"$answer"
      if [[ "$allowlisted" == true ]]; then
        info "${IP} is on a CrowdSec allowlist${allow_reason:+: ${allow_reason}}"
      else
        info "${IP} is not on a CrowdSec allowlist (parser whitelists are not visible here)"
      fi
    fi
  fi
  echo ""

  active="$(jq 'length' <<<"$decisions" 2>/dev/null)"
  active="${active:-0}"
  status=not_banned

  for (( i = 0; i < active; i++ )); do
    decision="$(jq -c ".[$i]" <<<"$decisions")"
    # \x1f, not tab: read collapses empty tab-separated fields.
    IFS=$'\x1f' read -r scenario origin duration simulated id scope value type < <(jq -r "$JQ_CLEAN"'
      [.scenario // "unknown", .origin // "unknown", .duration // "unknown", .simulated // false,
       .id // 0, .scope // "Ip", .value // "", .type // "ban"] | map(clean) | .[0] |= scrub | join("\u001f")' <<<"$decision")
    [[ "$id" =~ ^[0-9]+$ ]] || id=0
    # A manual or list ban has an alert too, but no request behind it.
    alert=""
    case "$origin" in
      CAPI|lists|cscli|cscli-import) ;;
      *) alert="$(jq -c --argjson id "$id" 'first(.[] | select(any(.decisions[]?; .id == $id))) // empty' <<<"$alerts")" ;;
    esac
    detail=null
    [[ -n "$alert" ]] && detail="$(alert_info "$alert")"

    if [[ "$simulated" == true ]]; then
      warn "This IP has a simulated ban (not blocking)"
    else
      status=banned
      warn "This IP is currently banned"
    fi
    if [[ -n "$value" && "$value" != "$IP" ]]; then
      row "Covers" "banned as ${scope} ${value}; unblocking lifts it for every address in it"
    fi
    [[ "$simulated" == true ]] && row "Note" "simulation mode: this decision does not block traffic"
    if [[ -n "$alert" ]]; then
      { read -r service; read -r client; read -r requests; read -r window; read -r host; } < <(jq -r '
        .service, .client,
        ((.requests[0:5] | join(", ")) + (if (.requests | length) > 5 then " and \((.requests | length) - 5) more" else "" end)
          + (if (.requests | length) > 0 then "; " else "" end) + "\(.events_count) events"),
        "\(.start) to \(.stop)", .host' <<<"$detail")
      row "Service" "${service:-unknown}"
    fi
    [[ "$type" == ban ]] || row "Type" "$type"
    row "Why" "$(describe_scenario "$scenario")"
    row "Source" "$(translate_origin "$origin")"
    if [[ -n "$alert" ]]; then
      row "Client" "${client:-unknown}"
      row "Requests" "$requests"
      row "When" "$window"
    elif [[ "$origin" == CAPI || "$origin" == lists || "$origin" == cscli* ]]; then
      row "Detail" "none: this ban did not come from a request to one of your services"
    fi
    row "Ban left" "$duration"
    echo ""

    found="$(jq -c --arg type "$type" --arg scenario "$scenario" --arg origin "$origin" --arg duration "$duration" \
      --arg scope "$scope" --arg value "$value" --argjson simulated "$([[ "$simulated" == true ]] && echo true || echo false)" \
      --argjson detail "$detail" \
      '. + [{type: $type, scenario: $scenario, origin: $origin, scope: $scope, value: $value, time_left: $duration,
             simulated: $simulated, detail: ($detail | if . then del(.host) else . end)}]' <<<"$found")"

    if [[ "$scenario" == *appsec-bot-challenge* ]]; then
      challenged=true
      [[ -n "$alert" ]] && challenge_host="$host"
    fi
  done

  # Alerts whose decisions are not among the active ones.
  past_json="$(jq -c --argjson active "$decisions" "$JQ_CLEAN"'
    [$active[].id] as $ids
    | [.[] | select(any(.decisions[]?; .id as $d | $ids | index($d)) | not)
       | {start: (.start_at // "unknown" | clean), scenario: (.scenario // "unknown" | clean | scrub), simulated: (.simulated // false)}]' <<<"$alerts")"
  past="$(jq -r '.[] | "   \(.start)  \(.scenario)\(if .simulated then " (simulated)" else "" end)"' <<<"$past_json")"

  # Without the key, community and list bans are unseen: "no local ban" is all.
  [[ "$status" == not_banned && "$HAS_KEY" != true ]] && status=unknown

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

  if [[ -r "$ACCESS_LOG" ]] && challenges="$(challenge_log "$IP")" && [[ -n "$challenges" ]]; then
    local certain likely last_seen passed paths
    { read -r certain; read -r likely; read -r last_seen; read -r passed; read -r paths; } < <(jq -r \
      '.certain, .likely, .last, .passed, (.paths | join(", "))' <<<"$challenges")
    if (( certain + likely > 0 )); then
      info "Bot challenge traffic in the Traefik access log: ${certain} request(s) to the challenge's own
paths, ${likely} likely challenge page(s) (a 200 that reached no backend)
Last: ${last_seen:-unknown}. Paths: ${paths}"
      if [[ "$passed" == true ]]; then
        info "It reached a backend afterwards, so it appears to have got through"
      elif (( active == 0 )); then
        challenged=true
      fi
    fi
  else
    challenges=null
  fi

  [[ "$challenged" == true ]] && bot_challenge_hint "$challenge_host"

  if [[ "$status" == banned ]]; then
    info "To unblock: docker exec crowdsec cscli decisions delete --ip ${IP}
Run it on your CrowdSec server: the read-only bouncer key cannot delete decisions."
  fi

  RESULT="$(jq -nc --arg ip "$IP" --arg status "$status" --arg address "$address" --arg reason "$allow_reason" \
    --argjson allowlisted "$allowlisted" --argjson decisions "$found" --argjson past "$past_json" \
    --argjson history "$have_alerts" --argjson challenges "$challenges" --argjson errors "$errors" \
    '{ip: $ip, status: $status, address: (if $address == "" then null else $address end),
      allowlisted: $allowlisted, allowlist_reason: (if $reason == "" then null else $reason end),
      decisions: $decisions, past_alerts: (if $history then $past else null end),
      challenges: $challenges, errors: $errors}')"
}

results=()
failed=false
any_banned=false
any_unknown=false
for ip in "${IPS[@]}"; do
  RESULT=""
  if [[ "$JSON" == true ]]; then
    check_one "$ip" >/dev/null
  else
    check_one "$ip"
  fi
  results+=("$RESULT")
  case "$(jq -r '.status' <<<"$RESULT")" in
    banned) any_banned=true ;;
    not_banned) ;;
    *) any_unknown=true
       # Without flags, only a failed lookup is an error.
       [[ "$(jq -r '.errors | length' <<<"$RESULT")" != 0 ]] && failed=true ;;
  esac
done

if [[ "$JSON" == true ]]; then
  printf '%s\n' "${results[@]}" | jq -s '{results: .}'
elif [[ "$HAS_MACHINE" != true ]]; then
  info "For the service, client, requests, past bans and allowlists, add a machine credential
(CROWDSEC_MACHINE_CREDENTIALS_FILE): it can read alerts, which this key cannot"
fi

if [[ "$CODES" == true ]]; then
  [[ "$any_banned" == true ]] && exit 3
  [[ "$any_unknown" == true ]] && exit 1
  exit 0
fi
[[ "$failed" == true ]] && exit 1
exit 0
