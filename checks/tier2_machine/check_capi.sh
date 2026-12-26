#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# check_capi.sh — Tier 2, needs machine credentials. STATUS: UNVERIFIED.
#
# Intended to check whether the community-blocklist connection to CAPI is
# alive. `cscli capi status` exists as a command, but — same caveat as
# bouncer listing — it's unconfirmed whether this data is reachable via an
# LAPI HTTP endpoint for a third-party machine-authenticated client, or
# whether it's a DB/local-only operation like bouncer add/delete turned out
# to be. Do not treat this script as working until that's checked against
# the swagger spec or a live instance. Left in as a placeholder rather than
# silently dropped, so the open question doesn't get lost.

set -uo pipefail
# shellcheck source=../../lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"

warn "check_capi.sh is a known placeholder — CAPI status may not be reachable via LAPI HTTP at all"
info "See the comment at the top of this file. Needs verification before this check can be trusted."
exit 0
