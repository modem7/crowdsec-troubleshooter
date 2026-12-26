#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# A client that cannot run JavaScript is challenged; check-ip must find it in
# the Traefik access log, in both log formats.
set -uo pipefail

export DISABLE_ONLINE_API=true CROWDSEC_BYPASS_DB_VOLUME_CHECK=true
export COLLECTIONS="crowdsecurity/appsec-bot-challenge"

mkdir -p /etc/crowdsec/acquis.d /tmp/traefik
cat >/etc/crowdsec/acquis.d/appsec.yaml <<'EOF'
source: appsec
listen_addr: 127.0.0.1:7422
appsec_configs:
  - crowdsecurity/appsec-bot-challenge*
labels:
  type: appsec
EOF
bash /docker_start.sh >/tmp/crowdsec.log 2>&1 &

url=http://127.0.0.1:8080
for _ in $(seq 1 180); do
  curl -sS -o /dev/null http://127.0.0.1:7422 2>/dev/null && curl -fsS "${url}/health" >/dev/null 2>&1 && break
  sleep 1
done
key="$(cscli bouncers add e2e -o raw)" || { tail -40 /tmp/crowdsec.log; exit 1; }

cat >/tmp/traefik/dynamic.yml <<EOF
http:
  routers:
    app:
      rule: PathPrefix(\`/\`)
      service: app
      middlewares: [crowdsec]
  services:
    app:
      loadBalancer:
        servers:
          - url: ${url}
  middlewares:
    crowdsec:
      plugin:
        bouncer:
          enabled: true
          crowdsecMode: live
          crowdsecLapiKey: ${key}
          crowdsecLapiHost: 127.0.0.1:8080
          crowdsecAppsecEnabled: true
          crowdsecAppsecHost: 127.0.0.1:7422
EOF

start_traefik() { # format port
  cd /tmp/traefik && traefik \
    --entrypoints.web.address=":$2" --entrypoints.web.forwardedheaders.insecure=true \
    --providers.file.filename=/tmp/traefik/dynamic.yml \
    --experimental.plugins.bouncer.modulename=github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin \
    --experimental.plugins.bouncer.version=v1.8.5 \
    --accesslog.filepath="/tmp/traefik/$1.log" --accesslog.format="$1" >"/tmp/traefik/$1.out" 2>&1 &
}

fail=0
expect() { # name haystack needle
  if [[ "$2" == *"$3"* ]]; then echo "ok - $1"; else echo "not ok - $1"; fail=1; fi
}

ip=198.51.100.50
for spec in json:8000 common:8001; do
  format="${spec%:*}" port="${spec#*:}"
  start_traefik "$format" "$port"
  for _ in $(seq 1 60); do
    code="$(curl -s -o /tmp/page -w '%{http_code}' -H "X-Forwarded-For: ${ip}" "http://127.0.0.1:${port}/some/page")"
    [[ "$code" != 000 && "$code" != 404 ]] && break
    sleep 1
  done
  curl -s -o /dev/null -H "X-Forwarded-For: ${ip}" "http://127.0.0.1:${port}/crowdsec-internal/challenge/challenge.js"
  sleep 2
  echo "== ${format}: page status ${code}"
  cat "/tmp/traefik/${format}.log"
  out="$(CROWDSEC_LAPI_URL="$url" CROWDSEC_LAPI_KEY="$key" HAS_BOUNCER_KEY=true HAS_MACHINE_CREDS=false \
    TRAEFIK_ACCESS_LOG_PATH="/tmp/traefik/${format}.log" bash /app/checks/tier1_bouncer_key/check_ip.sh --json "$ip")"
  echo "$out" | jq -c '.results[0].challenges'
  expect "${format}: challenge assets counted" "$(echo "$out" | jq -r '.results[0].challenges.certain >= 1')" true
  expect "${format}: challenge page counted" "$(echo "$out" | jq -r '.results[0].challenges.likely >= 1')" true
done
(( fail == 0 )) || { tail -20 /tmp/traefik/*.out; grep -i -E "appsec|error" /tmp/crowdsec.log | tail -20; }
exit "$fail"
