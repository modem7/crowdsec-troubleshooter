#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# check_blocklist.sh <url> — is the HTTP blocklist a firewall reads any good?
#
# With the URL alone: it answers, and every line is an address or range. With
# a read-only bouncer key too: it matches GET /v1/decisions. Named action only
# (`blocklist-check`), since it needs a URL. Read-only throughout.
#
# The official mirror (cs-blocklist-mirror) answers 404, not an empty 200,
# when it has no decisions to serve.
#
# The URL may carry a password, so it is never printed.
#
# Exit code: 0, or 1 when the list or LAPI failed. A mismatch is a warning:
# the mirror only refreshes every so often. 2 is a usage error.

set -uo pipefail
# shellcheck source=../../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"
# shellcheck source=../../lib/known_issues.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/known_issues.sh"
require_jq

URL="${1:-}"
if [[ $# -ne 1 || ! "$URL" =~ ^https?:// ]]; then
  echo "Usage: blocklist-check <http(s)://list-url>"
  exit 2
fi
ORIGINS="${CROWDSEC_BLOCKLIST_ORIGINS:-}"
if [[ -n "$ORIGINS" && ! "$ORIGINS" =~ ^[A-Za-z0-9_,:-]+$ ]]; then
  echo "CROWDSEC_BLOCKLIST_ORIGINS must be a comma-separated list, such as crowdsec,cscli"
  exit 2
fi

tmp="$(mktemp -d)" || exit 1
trap 'rm -rf "$tmp"' EXIT SIGTERM SIGINT
trap 'exit 130' SIGTERM SIGINT

# canon — one address or range per line in; "<key> <line-no> <value>" out, or
# "BAD <line-no>". The key is the family then the network bits, so one entry
# covers another when its key is a prefix of the other's. Blank lines and
# comment lines are skipped. Plain awk: the image has busybox awk.
canon() {
  awk '
    # cached: the same small numbers come up all through a long list
    function bin(n, width,   s, v, i, key) {
      key = width SUBSEP n
      if (key in cache) return cache[key]
      v = n
      for (i = 0; i < width; i++) { s = (v % 2) s; v = int(v / 2) }
      return cache[key] = s
    }
    function v4(a,   p, i, s) {
      if (split(a, p, ".") != 4) return ""
      for (i = 1; i <= 4; i++) {
        if (p[i] !~ /^[0-9]+$/ || length(p[i]) > 3 || p[i] + 0 > 255) return ""
        s = s bin(p[i] + 0, 8)
      }
      return s
    }
    function groups(part, out,   n, p, i, j, v, s) {
      if (part == "") return 0
      n = split(part, p, ":")
      for (i = 1; i <= n; i++) {
        if (p[i] !~ /^[0-9a-f]+$/ || length(p[i]) > 4) return -1
        v = 0
        for (j = 1; j <= length(p[i]); j++) v = v * 16 + index("0123456789abcdef", substr(p[i], j, 1)) - 1
        out[i] = bin(v, 16)
      }
      return n
    }
    function v6(a,   tail, t, gap, head, rest, h, r, nh, nr, i, s, want) {
      a = tolower(a)
      tail = ""
      want = 8
      if (a ~ /\./) {
        if (!match(a, /[0-9.]+$/)) return ""
        tail = v4(substr(a, RSTART))
        if (tail == "") return ""
        a = substr(a, 1, RSTART - 1)
        if (a !~ /:$/) return ""
        if (a !~ /::$/) sub(/:$/, "", a)
        want = 6
      }
      gap = index(a, "::")
      if (gap) {
        head = substr(a, 1, gap - 1)
        rest = substr(a, gap + 2)
        if (index(rest, "::") || rest ~ /^:/ || head ~ /:$/) return ""
      } else {
        head = a
        rest = ""
        if (a ~ /^:|:$/) return ""
      }
      nh = groups(head, h)
      nr = groups(rest, r)
      if (nh < 0 || nr < 0) return ""
      if (gap ? nh + nr >= want : nh != want) return ""
      for (i = 1; i <= nh; i++) s = s h[i]
      for (i = nh + nr; i < want; i++) s = s bin(0, 16)
      for (i = 1; i <= nr; i++) s = s r[i]
      return s tail
    }
    {
      sub(/\r$/, "")
      gsub(/^[ \t]+|[ \t]+$/, "")
      if ($0 == "" || $0 ~ /^[#;]/) next
      n = split($0, part, "/")
      bits = ""
      if (n <= 2) {
        if (index(part[1], ":")) { fam = 6; bits = v6(part[1]) }
        else { fam = 4; bits = v4(part[1]) }
      }
      len = length(bits)
      if (bits != "" && n == 2) {
        if (part[2] !~ /^[0-9]+$/ || length(part[2]) > 3 || part[2] + 0 > len) bits = ""
        else len = part[2] + 0
      }
      if (bits == "") print "BAD", NR
      else print fam ":" substr(bits, 1, len), NR, $0
    }
  '
}

# ---- the list itself --------------------------------------------------------

# Capped after decompression, so a huge or hostile body can't fill the disk.
# With -s, stderr carries only the status code.
MAX_BYTES="${BLOCKLIST_MAX_BYTES:-52428800}"
[[ "$MAX_BYTES" =~ ^[0-9]+$ ]] || MAX_BYTES=52428800
curl -s -g -L --compressed --connect-timeout 5 --max-time 60 -w '%{stderr}%{http_code}' \
  "$URL" 2>"$tmp/code" | head -c "$((MAX_BYTES + 1))" >"$tmp/list"
curl_status=${PIPESTATUS[0]}
code="$(<"$tmp/code")"
if (( $(wc -c <"$tmp/list") > MAX_BYTES )); then
  crit "The list is too large (over ${MAX_BYTES} bytes)"
  exit 1
fi

case "$code" in
  200) ;;
  401|403) crit "The list URL refused the request (HTTP ${code}) — check its authentication or trusted IPs"; exit 1 ;;
  404) crit "HTTP 404: a wrong path, or nothing to serve (the official mirror answers 404 when it has no decisions)"; exit 1 ;;
  000|"") crit "Couldn't fetch the list — check the address, and that this container can reach it"; exit 1 ;;
  *) crit "The list URL answered HTTP ${code}"; exit 1 ;;
esac
if (( curl_status != 0 )); then
  crit "Couldn't fetch the whole list (curl exit ${curl_status})"
  exit 1
fi

canon <"$tmp/list" >"$tmp/listed"
bad="$(awk '$1 == "BAD"' "$tmp/listed" | wc -l)"
if (( bad > 0 )); then
  crit "${bad} line(s) are not an IP address or range. Line numbers: $(awk '$1 == "BAD" {n++; if (n <= 5) printf "%s%s", (n > 1 ? ", " : ""), $2}' "$tmp/listed")"
  exit 1
fi
total="$(wc -l <"$tmp/listed")"
if (( total == 0 )); then
  crit "The list is empty"
  exit 1
fi
ok "The list answers with ${total} entries, all addresses or ranges"
slash32="$(awk '$3 ~ /\/32$/ && $1 ~ /^4:/' "$tmp/listed" | wc -l)"
(( slash32 == 0 )) || info "${slash32} line(s) end in /32: some firewalls reject that and want the bare address"
# Shorter than /8 (IPv4) or /16 (IPv6): the key is "4:" or "6:" plus the bits.
huge="$(awk '(/^4:/ && length($1) < 10) || (/^6:/ && length($1) < 18)' "$tmp/listed" | wc -l)"
(( huge == 0 )) || warn "${huge} entry(ies) cover a huge range (shorter than /8, or /16 for IPv6): check that is intended"

# ---- against CrowdSec --------------------------------------------------------

if [[ -z "${CROWDSEC_LAPI_URL:-}" || -z "${CROWDSEC_LAPI_KEY:-}" ]]; then
  skip "Comparing the list with what CrowdSec has banned now" \
    "A list can look fine and still be stale or incomplete. A read-only bouncer key lets this compare the two." \
    "Run on your CrowdSec server: docker exec crowdsec cscli bouncers add troubleshooter-readonly — then set CROWDSEC_LAPI_URL, and CROWDSEC_LAPI_KEY to the key it prints" \
    "Run on your CrowdSec server: docker exec crowdsec cscli bouncers delete troubleshooter-readonly — then unset CROWDSEC_LAPI_KEY"
  exit 0
fi

# decisions <query> <file> — the key goes in on stdin so it never shows in `ps`.
decisions() {
  curl -fsS --connect-timeout 5 --max-time 60 -H @- -o "$2" "${CROWDSEC_LAPI_URL}/v1/decisions${1}" \
    <<<"X-Api-Key: ${CROWDSEC_LAPI_KEY}" 2>/dev/null \
    && jq -e 'type == "array" or . == null' "$2" >/dev/null 2>&1
}

if ! decisions "${ORIGINS:+?origins=${ORIGINS}}" "$tmp/decisions.json"; then
  crit "Couldn't reach LAPI for the decisions — check CROWDSEC_LAPI_URL and CROWDSEC_LAPI_KEY"
  exit 1
fi

# values <jq-filter> — addresses of the IP and range decisions, keyed
values() {
  jq -r ".[]? | select((.scope // \"\" | ascii_downcase) | . == \"ip\" or . == \"range\") | ${1} | .value" \
    "$tmp/decisions.json" | canon | awk '$1 != "BAD" && !seen[$1]++'
}
values 'select(.type == "ban")' >"$tmp/banned"
values 'select(.type != "ban")' | cat "$tmp/banned" - >"$tmp/all"

# "M value": banned, and no list entry covers it. "E value": listed, but no
# decision covers it and none lies inside it (an aggregated range).
awk '
  function covered(key, set, lens,   l) {
    for (l in lens) if (l + 0 <= length(key) && (substr(key, 1, l) in set)) return 1
    return 0
  }
  FILENAME == ARGV[1] { listed[$1] = $3; llen[length($1)] = 1; next }
  FILENAME == ARGV[2] {
    all[$1] = 1; alen[length($1)] = 1
    for (l in llen) if (l + 0 <= length($1)) holds[substr($1, 1, l)] = 1
    next
  }
  !covered($1, listed, llen) { print "M", $3 }
  END { for (k in listed) if (!(k in holds) && !covered(k, all, alen)) print "E", listed[k] }
' "$tmp/listed" "$tmp/all" "$tmp/banned" >"$tmp/diff"

# names <M|E> — "count: first five"
names() {
  awk -v t="$1" '$1 == t {n++; if (n <= 5) s = s (n > 1 ? ", " : "") $2} END {print n + 0, s}' "$tmp/diff"
}
read -r missing missing_names <<<"$(names M)"
read -r extra extra_names <<<"$(names E)"

if (( missing == 0 && extra == 0 )); then
  ok "The list matches CrowdSec's current bans${ORIGINS:+ from ${ORIGINS}}"
  exit 0
fi
(( missing == 0 )) || warn "${missing} banned but not in the list: ${missing_names}"
(( extra == 0 )) || warn "${extra} in the list but not banned: ${extra_names}"

# CrowdSec keeps only the longest ban per address before it filters by origin,
# so a mirror limited to some origins never hears of the shorter one.
if [[ -n "$ORIGINS" ]] && (( missing > 0 )); then
  hidden=0
  while read -r address; do
    decisions "?ip=${address%/*}" "$tmp/byip.json" || continue
    by="$(jq -r --arg v "$address" --arg origins "$ORIGINS" '
      def secs: . as $d
        | [scan("([0-9.]+)(ms|us|µs|ns|h|m|s)")
           | (.[0] | tonumber) * ({h: 3600, m: 60, s: 1, ms: 0.001}[.[1]] // 0)]
        | add // 0 | if ($d | startswith("-")) then -. else . end;
      ($origins | split(",")) as $mine
      | [.[]? | select(.type == "ban" and .value == $v) | {origin, left: (.duration | secs)}] as $bans
      | ([$bans[] | select(.origin as $o | $mine | index($o)) | .left] | max) as $own
      | [$bans[] | select(.origin as $o | $mine | index($o) | not)] | max_by(.left)
      | select(. != null and $own != null and .left > $own) | .origin | gsub("[^A-Za-z0-9_:-]"; "")' \
      "$tmp/byip.json")"
    [[ -n "$by" ]] || continue
    hidden=1
    warn "${address} is hidden by a longer ${by} ban"
  done < <(awk '$1 == "M" {print $2}' "$tmp/diff" | head -20)
  (( hidden == 0 )) || kb_hint blocklist-ban-hidden-by-longer-one
fi

info "If this lasts longer than your mirror's refresh time, the mirror is out of step"
exit 0
