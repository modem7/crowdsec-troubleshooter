#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# check_blocklist.sh — fetches an HTTP blocklist and, with a bouncer key,
# compares it with GET /v1/decisions. One mock serves both: /list* and /v1/*.

load test_helper.bash

CHECK="checks/tier1_bouncer_key/check_blocklist.sh"

setup() {
  cd "$BATS_TEST_DIRNAME/.."
  unset CROWDSEC_LAPI_URL CROWDSEC_LAPI_KEY CROWDSEC_BLOCKLIST_ORIGINS
  MOCK="$BATS_TEST_TMPDIR/mock"
  mkdir -p "$MOCK"
  printf '[]' >"$MOCK/filtered.json"
  printf 'null' >"$MOCK/byip.json"
}

teardown() {
  stop_mock_lapi 8240
}

# serve [list-status] — bodies come from $MOCK/list, filtered.json and byip.json
serve() {
  start_mock_lapi 8240 "    def do_GET(self):
        p = self.path
        if p.startswith('/list'):
            code, name = ${1:-200}, 'list'
        elif 'ip=' in p:
            code, name = 200, 'byip.json'
        else:
            code, name = 200, 'filtered.json'
        self.send_response(code); self.end_headers()
        self.wfile.write(open('${MOCK}/' + name, 'rb').read())"
}

with_key() {
  export CROWDSEC_LAPI_URL="http://127.0.0.1:8240"
  export CROWDSEC_LAPI_KEY="test-key"
}

check() {
  run bash "$CHECK" "http://127.0.0.1:8240/list"
}

# ban <value> [origin] [duration] [scope]
ban() {
  printf '{"type":"ban","value":"%s","origin":"%s","duration":"%s","scope":"%s"}' \
    "$1" "${2:-crowdsec}" "${3:-4h0m0s}" "${4:-Ip}"
}

@test "usage error without a URL or with a non-HTTP one" {
  run bash "$CHECK"
  [ "$status" -eq 2 ]
  run bash "$CHECK" "file:///etc/passwd"
  [ "$status" -eq 2 ]
}

@test "a valid list passes and reports the count, ignoring comments and CRLF" {
  printf '# header\r\n1.2.3.4\r\n\r\n10.0.0.0/8\r\n2001:db8::1\r\n' >"$MOCK/list"
  serve
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"3 entries"* ]]
}

@test "reports /32 lines" {
  printf '1.2.3.4/32\n' >"$MOCK/list"
  serve
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 line(s) end in /32"* ]]
}

@test "fails on lines that are not addresses, without printing them" {
  printf '1.2.3.4\n<html>secret\n999.1.1.1\n1.2.3.4/33\n2001:db8:::1\n1:2:3\n' >"$MOCK/list"
  serve
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"5 line(s)"* ]]
  [[ "$output" == *"2, 3, 4, 5, 6"* ]]
  [[ "$output" != *"secret"* ]]
}

@test "404 is reported as an empty list or wrong path" {
  : >"$MOCK/list"
  serve 404
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"404"* ]]
  [[ "$output" == *"nothing to serve"* ]]
}

@test "fails on an empty 200" {
  : >"$MOCK/list"
  serve
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"empty"* ]]
}

@test "fails when refused" {
  : >"$MOCK/list"
  serve 403
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"403"* ]]
}

@test "fails when unreachable, without printing the URL's password" {
  run bash "$CHECK" "http://user:hunter2@127.0.0.1:1/list"
  [ "$status" -eq 1 ]
  [[ "$output" == *"Couldn't fetch"* ]]
  [[ "$output" != *"hunter2"* ]]
}

@test "without a bouncer key, explains the comparison it skipped" {
  printf '1.2.3.4\n' >"$MOCK/list"
  serve
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"🔒"* ]]
}

@test "matches across IPv6 spellings and aggregated ranges" {
  printf '2001:DB8:0:0:0:0:0:1\n192.0.2.0/31\n198.51.100.0/24\n' >"$MOCK/list"
  printf '[%s,%s,%s,%s]' "$(ban 2001:db8::1)" "$(ban 192.0.2.0)" "$(ban 192.0.2.1)" \
    "$(ban 198.51.100.7)" >"$MOCK/filtered.json"
  serve
  with_key
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"matches"* ]]
}

@test "warns about missing and extra addresses" {
  printf '1.2.3.4\n9.9.9.9\n' >"$MOCK/list"
  printf '[%s,%s]' "$(ban 1.2.3.4)" "$(ban 5.6.7.8)" >"$MOCK/filtered.json"
  serve
  with_key
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 banned but not in the list: 5.6.7.8"* ]]
  [[ "$output" == *"1 in the list but not banned: 9.9.9.9"* ]]
}

@test "a null decision list means everything listed is extra" {
  printf '9.9.9.9\n' >"$MOCK/list"
  printf 'null' >"$MOCK/filtered.json"
  serve
  with_key
  check
  [[ "$output" == *"1 in the list but not banned"* ]]
}

@test "names a ban hidden by a longer one from another origin" {
  printf '1.2.3.4\n' >"$MOCK/list"
  printf '[%s,%s]' "$(ban 1.2.3.4)" "$(ban 5.6.7.8 crowdsec 1h0m0s)" >"$MOCK/filtered.json"
  printf '[%s,%s]' "$(ban 5.6.7.8 crowdsec 1h0m0s)" "$(ban 5.6.7.8 CAPI 100h0m0.5s)" >"$MOCK/byip.json"
  serve
  with_key
  export CROWDSEC_BLOCKLIST_ORIGINS="crowdsec,cscli"
  check
  [[ "$output" == *"5.6.7.8 is hidden by a longer CAPI ban"* ]]
  [[ "$output" == *"crowdsec/issues/3373"* ]]
}

@test "fails when LAPI is unreachable" {
  printf '1.2.3.4\n' >"$MOCK/list"
  serve
  with_key
  export CROWDSEC_LAPI_URL="http://127.0.0.1:1"
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"Couldn't reach LAPI"* ]]
}

@test "troubleshoot.sh runs blocklist-check without CROWDSEC_LAPI_URL" {
  printf '1.2.3.4\n' >"$MOCK/list"
  serve
  run bash troubleshoot.sh blocklist-check "http://127.0.0.1:8240/list"
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 entries"* ]]
}

@test "IPv6 ranges and short IPv4 ranges cover their addresses" {
  printf '2001:db8::/64\n2001:db9::/32\n10.0.0.0/7\n' >"$MOCK/list"
  printf '[%s,%s,%s]' "$(ban 2001:db8::1)" "$(ban 2001:db9:1::5)" "$(ban 11.1.2.3)" >"$MOCK/filtered.json"
  serve
  with_key
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"matches"* ]]
}

@test "rejects an IPv4 tail that is not after a colon" {
  printf '::ffff1.2.3.4\n1:2:3:4:5:a1.2.3.4\n' >"$MOCK/list"
  serve
  check
  [ "$status" -eq 1 ]
  [[ "$output" == *"2 line(s)"* ]]
}

@test "warns about an entry that covers a huge range" {
  printf '0.0.0.0/0\n' >"$MOCK/list"
  serve
  check
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 entry(ies) cover a huge range"* ]]
}

@test "fails on a list over the size limit" {
  head -c 3000 /dev/zero | tr '\0' '#' >"$MOCK/list"
  serve
  BLOCKLIST_MAX_BYTES=2000 check
  [ "$status" -eq 1 ]
  [[ "$output" == *"too large"* ]]
}
