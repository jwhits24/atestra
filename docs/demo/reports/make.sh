#!/bin/sh
# Records the three reporting demos from real Atestra output:
#   atestra-slack-alerts  real-time Slack posts, then the daily report post
#   atestra-email-reports real-time batch emails, then the daily report email
#   atestra-daily-report  the HTML page attached to the daily report email
#
# A sample session (sim.py) runs 12 tool calls through the plugin's real hooks with delivery set up to
# send to two local stand-ins started by capture.py: a webhook receiver (in place of Slack) and an SMTP
# server (in place of a mail provider). The chat and mail windows in the recordings are generic
# illustrations; every message in them is the exact text Atestra sent.
#
# Needs: python3 with cryptography and aiosmtpd, node with playwright, ffmpeg. Takes about 6 minutes
# (calls are spaced 25 seconds apart so the timestamps read naturally). Writes to site/public/demo/.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"; REPO="$(cd "$HERE/../../.." && pwd)"
WORK="$(mktemp -d)"; export WORK ATESTRA_REPO="$REPO"
cleanup() { kill "$CAP" "$WEB" 2>/dev/null || true; rm -rf "$WORK"; }
python3 "$HERE/capture.py" "$WORK/out" & CAP=$!
trap cleanup EXIT
sleep 1
python3 "$HERE/sim.py" 25 > "$WORK/sim.log"
python3 "$HERE/build_slack.py"; python3 "$HERE/build_mail.py"
cp "$HERE/report.tpl.html" "$WORK/report-wrap.html"
python3 -m http.server 8770 --bind 127.0.0.1 --directory "$WORK" >/dev/null 2>&1 & WEB=$!
sleep 1
node "$HERE/record.js" "$WORK/slack.html" "$WORK/fr-slack" 1000 600
node "$HERE/record.js" "$WORK/mail.html" "$WORK/fr-mail" 1000 600
node "$HERE/record.js" http://127.0.0.1:8770/report-wrap.html "$WORK/fr-report" 1000 600
OUT="$REPO/site/public/demo"
sh "$HERE/encode.sh" "$WORK/fr-slack" "$OUT/atestra-slack-alerts"
sh "$HERE/encode.sh" "$WORK/fr-mail" "$OUT/atestra-email-reports"
sh "$HERE/encode.sh" "$WORK/fr-report" "$OUT/atestra-daily-report"
