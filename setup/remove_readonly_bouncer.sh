#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Alex Lane (modem7)

# remove_readonly_bouncer.sh — the undo counterpart to add_readonly_bouncer.sh

set -uo pipefail
BOUNCER_NAME="${1:-troubleshooter-readonly}"

cat <<EOF

To remove the read-only key this tool has been using, run this on your
CrowdSec server:

    docker exec crowdsec cscli bouncers delete ${BOUNCER_NAME}

Then remove CROWDSEC_LAPI_KEY from this container's environment/secrets.
The block checker (check-ip) then needs a machine credential, and can no
longer see community or list bans; without one it stops working. The
ban-count stats stop too.

EOF
