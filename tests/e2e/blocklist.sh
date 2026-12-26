#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# blocklist-check against a real LAPI and mirror: the cases the unit tests can
# only mock.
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
key="$(cscli bouncers add e2e -o raw)"
mirror_key="$(cscli bouncers add e2e-mirror -o raw)"
token="$(curl -fsS -H 'Content-Type: application/json' -d '{"machine_id":"e2e","password":"e2e-throwaway"}' "${url}/v1/watchers/login" | jq -r .token)"

cat >/tmp/mirror.yaml <<EOF
config_version: v1.0
crowdsec_config:
  lapi_key: ${mirror_key}
  lapi_url: ${url}
  update_frequency: 2s
  only_include_decisions_from: ["cscli", "crowdsec"]
blocklists:
  - format: plain_text
    endpoint: /security/blocklist
    authentication:
      type: none
listen_uri: 127.0.0.1:41412
log_media: stdout
log_level: info
EOF
crowdsec-blocklist-mirror -c /tmp/mirror.yaml >/tmp/mirror.log 2>&1 &
list=http://127.0.0.1:41412/security/blocklist

# A decision with a chosen origin and duration, as the central API would leave it.
post_alert() { # ip origin duration
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  jq -n --arg ip "$1" --arg origin "$2" --arg d "$3" --arg now "$now" '[{
    capacity:0, leakspeed:"0", events:[], events_count:0, message:"e2e",
    scenario:"e2e/synthetic", scenario_hash:"", scenario_version:"", simulated:false,
    start_at:$now, stop_at:$now, source:{scope:"crowdsecurity/community-blocklist", value:""},
    decisions:[{duration:$d, origin:$origin, scenario:"e2e/synthetic", scope:"Ip", type:"ban", value:$ip}]}]' |
    curl -sS -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' -d @- "${url}/v1/alerts" >/dev/null
}

fail=0
expect() { # name exit-code pattern
  local out code
  out="$(CROWDSEC_LAPI_URL="$url" CROWDSEC_LAPI_KEY="$key" bash /app/troubleshoot.sh blocklist-check "$list" 2>&1)"
  code=$?
  if [[ "$code" == "$2" && "$out" == *"$3"* ]]; then echo "ok - $1"
  else echo "not ok - $1 (exit ${code}): ${out}"; fail=1; fi
}

sleep 4
expect "an empty mirror answers 404" 1 "HTTP 404"

cscli decisions add --ip 198.51.100.1 >/dev/null
cscli decisions add --range 203.0.113.0/24 >/dev/null
cscli decisions add --ip 2001:db8::1 >/dev/null
sleep 6
export CROWDSEC_BLOCKLIST_ORIGINS=cscli,crowdsec
expect "bans, a range and IPv6 match" 0 "matches CrowdSec"
unset CROWDSEC_BLOCKLIST_ORIGINS

post_alert 198.51.100.2 CAPI 100h
sleep 6
expect "without origins the community ban is missing" 0 "1 banned but not in the list: 198.51.100.2"

# CrowdSec bug 3373: a longer CAPI ban hides the local one from the mirror.
post_alert 198.51.100.3 CAPI 100h
cscli decisions add --ip 198.51.100.3 --duration 1h >/dev/null
sleep 6
export CROWDSEC_BLOCKLIST_ORIGINS=cscli,crowdsec
expect "a ban hidden by a longer one is named" 0 "198.51.100.3 is hidden by a longer CAPI ban"

(( fail == 0 )) || tail -20 /tmp/mirror.log
exit "$fail"
