#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# check_ip.sh against a real LAPI: the cases the unit tests can only mock.
set -uo pipefail

# No central API: this must never register an identity anywhere.
export DISABLE_ONLINE_API=true NO_HUB_UPGRADE=true CROWDSEC_BYPASS_DB_VOLUME_CHECK=true
bash /docker_start.sh >/tmp/crowdsec.log 2>&1 &

url=http://127.0.0.1:8080
for _ in $(seq 1 120); do
  curl -fsS "${url}/health" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "${url}/health" >/dev/null || { tail -30 /tmp/crowdsec.log; exit 1; }

cscli machines add e2e --password e2e-throwaway -f /dev/null --force >/dev/null
printf '{"login":"e2e","password":"e2e-throwaway"}' >/tmp/creds.json
key="$(cscli bouncers add e2e -o raw)"
token="$(curl -fsS -H 'Content-Type: application/json' -d '{"machine_id":"e2e","password":"e2e-throwaway"}' "${url}/v1/watchers/login" | jq -r .token)"

# A decision with a chosen origin, as the central API or a list would leave it.
post_alert() { # ip origin source-scope [simulated]
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  jq -n --arg ip "$1" --arg origin "$2" --arg scope "$3" --arg now "$now" --argjson sim "${4:-false}" '[{
    capacity:0, leakspeed:"0", events:[], events_count:0, message:"e2e",
    scenario:"e2e/synthetic", scenario_hash:"", scenario_version:"", simulated:$sim,
    start_at:$now, stop_at:$now, source:{scope:$scope, value:""},
    decisions:[{duration:"1h", origin:$origin, scenario:"e2e/synthetic", scope:"Ip", type:"ban", value:$ip, simulated:$sim}]}]' |
    curl -sS -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' -d @- "${url}/v1/alerts" >/dev/null
}

cscli decisions add --ip 198.51.100.1 --reason "manual test" >/dev/null
cscli decisions add --range 203.0.113.0/24 >/dev/null
post_alert 198.51.100.2 CAPI crowdsecurity/community-blocklist
post_alert 198.51.100.3 lists lists:e2e-list
cscli allowlists create e2e -d e2e >/dev/null
cscli allowlists add e2e 198.51.100.9 192.0.2.0/24 >/dev/null

post_alert 198.51.100.4 crowdsec Ip true

fail=0
expect() { # name jq-filter json
  if jq -e "$2" <<<"$3" >/dev/null; then echo "ok - $1"; else echo "not ok - $1: $3"; fail=1; fi
}
check() {
  CROWDSEC_LAPI_URL="$url" CROWDSEC_LAPI_KEY="$key" CROWDSEC_MACHINE_CREDENTIALS_FILE=/tmp/creds.json \
    HAS_BOUNCER_KEY=true HAS_MACHINE_CREDS="${MACHINE:-true}" bash /app/checks/tier1_bouncer_key/check_ip.sh "$@"
}

json="$(check --json 198.51.100.1 203.0.113.7 198.51.100.2 198.51.100.3 198.51.100.4 198.51.100.9 2001:db8::1)"
code=$?
r='.results[]'
expect "any ban exits 3" ". == 3" "$code"
expect "manual ban has no request detail" "$r | select(.ip == \"198.51.100.1\") | .status == \"banned\" and .decisions[0].detail == null" "$json"
expect "range ban is found and labelled" "$r | select(.ip == \"203.0.113.7\") | .status == \"banned\" and .decisions[0].scope == \"Range\" and .decisions[0].value == \"203.0.113.0/24\"" "$json"
expect "community ban is found" "$r | select(.ip == \"198.51.100.2\") | .status == \"banned\" and .decisions[0].origin == \"CAPI\"" "$json"
expect "list ban is found" "$r | select(.ip == \"198.51.100.3\") | .status == \"banned\" and .decisions[0].origin == \"lists\"" "$json"
expect "simulated ban is shown, not counted" "$r | select(.ip == \"198.51.100.4\") | .status == \"not_banned\" and .decisions[0].simulated" "$json"
expect "allowlisted IP says so" "$r | select(.ip == \"198.51.100.9\") | .status == \"not_banned\" and .allowlisted == true" "$json"
expect "IPv6 is accepted" "$r | select(.ip == \"2001:db8::1\") | .status == \"not_banned\" and .allowlisted == false" "$json"

json="$(MACHINE=false check --json 198.51.100.9)"
expect "key only still works, allowlist unknown" "$r | .status == \"not_banned\" and .allowlisted == null and .past_alerts == null" "$json"
check --exit-code 198.51.100.9 >/dev/null; expect "not banned exits 0" ". == 0" "$?"
check 198.51.100.1 >/dev/null; expect "without flags a ban exits 0" ". == 0" "$?"

check 198.51.100.1 198.51.100.4 198.51.100.9
exit "$fail"
