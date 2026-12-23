#!/usr/bin/env bats
load test_helper.bash

CHECK="checks/tier1_bouncer_key/check_ip.sh"

setup() {
  cd "$BATS_TEST_DIRNAME/.."
}

@test "skips cleanly when HAS_BOUNCER_KEY is false" {
  export HAS_BOUNCER_KEY=false
  run bash "$CHECK" 198.51.100.23
  [ "$status" -eq 0 ]
  [[ "$output" == *"cscli bouncers add troubleshooter-readonly"* ]]
}

@test "reports not banned when LAPI returns an empty array" {
  start_mock_lapi 8212 "    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b'[]')"
  export HAS_BOUNCER_KEY=true
  export CROWDSEC_LAPI_URL="http://127.0.0.1:8212"
  export CROWDSEC_LAPI_KEY="test-key"
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8212
  [ "$status" -eq 0 ]
  [[ "$output" == *"not currently banned"* ]]
}

@test "reports banned with reason and prints the unblock command" {
  start_mock_lapi 8213 "    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b'[{\"scenario\": \"crowdsecurity/http-probing\", \"origin\": \"crowdsec\", \"duration\": \"4h\"}]')"
  export HAS_BOUNCER_KEY=true
  export CROWDSEC_LAPI_URL="http://127.0.0.1:8213"
  export CROWDSEC_LAPI_KEY="test-key"
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8213
  [ "$status" -eq 0 ]
  [[ "$output" == *"currently banned"* ]]
  [[ "$output" == *"scanning for vulnerabilities"* ]]
  [[ "$output" == *"docker exec crowdsec cscli decisions delete --ip 198.51.100.23"* ]]
  [[ "$output" == *"read-only bouncer"* ]]
}

@test "reports every decision when an IP has more than one active ban" {
  start_mock_lapi 8214 "    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b'[{\"scenario\": \"crowdsecurity/ssh-bf\", \"origin\": \"crowdsec\", \"duration\": \"4h\"}, {\"scenario\": \"crowdsecurity/http-dos\", \"origin\": \"CAPI\", \"duration\": \"1h\"}]')"
  export HAS_BOUNCER_KEY=true
  export CROWDSEC_LAPI_URL="http://127.0.0.1:8214"
  export CROWDSEC_LAPI_KEY="test-key"
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8214
  [ "$status" -eq 0 ]
  [[ "$output" == *"repeated failed SSH logins"* ]]
  [[ "$output" == *"excessive request rate (possible DoS)"* ]]
  [[ "$output" == *"community blocklist (shared threat intelligence)"* ]]
  # exactly two, not one merged/duplicated/missing
  [ "$(grep -c 'This IP is currently banned' <<<"$output")" -eq 2 ]
}

@test "falls back to 'unknown' for a decision missing scenario/origin/duration fields" {
  start_mock_lapi 8215 "    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b'[{}]')"
  export HAS_BOUNCER_KEY=true
  export CROWDSEC_LAPI_URL="http://127.0.0.1:8215"
  export CROWDSEC_LAPI_KEY="test-key"
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8215
  [ "$status" -eq 0 ]
  [[ "$output" == *"Why       unknown"* ]]
  [[ "$output" == *"Ban left  unknown"* ]]
}

@test "fails clearly when LAPI is unreachable" {
  export HAS_BOUNCER_KEY=true
  export CROWDSEC_LAPI_URL="http://127.0.0.1:1"
  export CROWDSEC_LAPI_KEY="test-key"
  run bash "$CHECK" 198.51.100.23
  [ "$status" -ne 0 ]
  [[ "$output" == *"Couldn't reach LAPI"* ]]
}

# Alert shape copied from a real CrowdSec 1.8.3 `cscli alerts inspect -o json`:
# event meta is a key/value list, alert meta values are JSON arrays in a string,
# and an expired decision has a negative duration.
start_alert_mock() {
  local port="$1" decisions="$2" alert_duration="$3"
  cat >"$BATS_TEST_TMPDIR/alerts.json" <<EOF
[{"scenario":"crowdsecurity/appsec-bot-challenge-too-many-requests","events_count":13,
  "start_at":"2027-01-15T09:00:00Z","stop_at":"2027-01-15T09:00:56Z",
  "decisions":[{"id":7,"duration":"${alert_duration}","origin":"crowdsec"}],
  "meta":[{"key":"user_agent","value":"[\"ExampleApp/1.0\"]"}],
  "events":[{"meta":[{"key":"service","value":"appsec"},
    {"key":"target_host","value":"app.example.com"},
    {"key":"http_user_agent","value":"ExampleApp\u001b[2J/1.0"},
    {"key":"target_uri","value":"/media/providers?X-Plex-Token=SECRET123"}]}]}]
EOF
  printf '%s' "$decisions" >"$BATS_TEST_TMPDIR/decisions.json"
  start_mock_lapi "$port" "    def reply(self, body):
        self.send_response(200); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        self.reply(b'{\"token\": \"t\"}')
    def do_GET(self):
        name = 'alerts.json' if self.path.startswith('/v1/alerts') else 'decisions.json'
        self.reply(open('$BATS_TEST_TMPDIR/' + name, 'rb').read())"
  export CROWDSEC_LAPI_URL="http://127.0.0.1:${port}"
  echo '{"login":"m","password":"p"}' >"$BATS_TEST_TMPDIR/creds.json"
  export CROWDSEC_MACHINE_CREDENTIALS_FILE="$BATS_TEST_TMPDIR/creds.json"
  export HAS_MACHINE_CREDS=true HAS_BOUNCER_KEY=true CROWDSEC_LAPI_KEY=k
}

ACTIVE='[{"id":7,"scenario":"crowdsecurity/appsec-bot-challenge-too-many-requests","origin":"crowdsec","duration":"23h30m"}]'

@test "with a machine credential, shows service, client, requests, window and exemption hint" {
  start_alert_mock 8216 "$ACTIVE" "23h30m"
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8216
  [ "$status" -eq 0 ]
  [[ "$output" == *"Service   app.example.com (AppSec component)"* ]]
  [[ "$output" == *"failed the AppSec bot challenge"* ]]
  [[ "$output" == *"Requests  /media/providers?<removed>; 13 events"* ]]
  [[ "$output" == *"When      2027-01-15T09:00:00Z to 2027-01-15T09:00:56Z"* ]]
  [[ "$output" == *"Ban left  23h30m"* ]]
  [[ "$output" == *'req.Host == "app.example.com"'* ]]
  [[ "$output" == *"Client    ExampleApp[2J/1.0"* ]]
  [[ "$output" != *"SECRET123"* ]]
}

@test "an expired ban is listed as a past alert, not as never banned" {
  start_alert_mock 8217 '[]' "-4m8s"
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8217
  [ "$status" -eq 0 ]
  [[ "$output" == *"not currently banned, but has past alerts"* ]]
  [[ "$output" == *"2027-01-15T09:00:00Z  crowdsecurity/appsec-bot-challenge-too-many-requests"* ]]
}

@test "machine credential without a bouncer key does not claim the IP is not banned" {
  start_alert_mock 8218 '[]' "-4m8s"
  export HAS_BOUNCER_KEY=false
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8218
  [ "$status" -eq 0 ]
  [[ "$output" == *"Community and list bans need CROWDSEC_LAPI_KEY"* ]]
  [[ "$output" != *"not currently banned"* ]]
}

@test "a community blocklist ban says there is no local request detail" {
  start_mock_lapi 8219 "    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b'[{\"id\":9,\"scenario\":\"http:scan\",\"origin\":\"CAPI\",\"duration\":\"1h\"}]')"
  export HAS_BOUNCER_KEY=true CROWDSEC_LAPI_URL="http://127.0.0.1:8219" CROWDSEC_LAPI_KEY=k
  run bash "$CHECK" 100.101.102.103
  stop_mock_lapi 8219
  [[ "$output" == *"did not come from a request to one of your services"* ]]
  [[ "$output" == *"100.64.0.0/10"* ]]
}

@test "rejects an argument that is not an IP address" {
  run bash "$CHECK" '1.2.3.4&include_capi=true'
  [ "$status" -eq 2 ]
}

@test "a redirect from the LAPI URL is an error, not 'not banned'" {
  start_mock_lapi 8220 "    def do_GET(self):
        self.send_response(301); self.send_header('Location', 'https://example.com/'); self.end_headers()
        self.wfile.write(b'Moved Permanently')"
  export HAS_BOUNCER_KEY=true CROWDSEC_LAPI_URL="http://127.0.0.1:8220" CROWDSEC_LAPI_KEY=k
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8220
  [ "$status" -eq 1 ]
  [[ "$output" != *"not currently banned"* ]]
}

@test "secrets after a newline, an encoded ? or a ; are not printed, and odd types do not blank fields" {
  start_alert_mock 8221 "$ACTIVE" "23h30m"
  cat >"$BATS_TEST_TMPDIR/alerts.json" <<'JSON'
[{"decisions":[{"id":7}],"events_count":3,"meta":[{"key":"target_uri","value":"123"}],
  "events":[{"meta":[{"key":"target_host","value":"app.example.com"},
    {"key":"target_uri","value":"/a?t=1\nSECRET1"},
    {"key":"target_uri","value":"/b%3Ftoken=SECRET2"},
    {"key":"target_uri","value":"/c;jsessionid=SECRET3"}]}]}]
JSON
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8221
  [ "$status" -eq 0 ]
  [[ "$output" == *"Service   app.example.com"* ]]
  [[ "$output" != *"SECRET"* ]]
}

@test "a range ban says what it covers" {
  start_mock_lapi 8222 "    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b'[{\"id\":1,\"scope\":\"Range\",\"value\":\"198.51.100.0/24\",\"scenario\":\"\",\"origin\":\"cscli\",\"duration\":\"1h\"}]')"
  export HAS_BOUNCER_KEY=true CROWDSEC_LAPI_URL="http://127.0.0.1:8222" CROWDSEC_LAPI_KEY=k
  run bash "$CHECK" 198.51.100.23
  stop_mock_lapi 8222
  [[ "$output" == *"banned as Range 198.51.100.0/24"* ]]
  [[ "$output" == *"Ban left  1h"* ]]
}
