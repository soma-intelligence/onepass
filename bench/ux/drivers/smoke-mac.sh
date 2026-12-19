#!/usr/bin/env bash
# Smoke test of the Mac accessibility driver against a bench run's Mac copy.
#
#   bench/ux/drivers/smoke-mac.sh <runDir>
#
# Launches <runDir>/mac/OnePass.app with demo data, waits for the RX sidebar, opens Home
# (the app may restore another section), waits for the RX home, dumps the tree, captures the window. Seeding runs a real Argon2id: wait up to 600 s.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
RUN="${1:?usage: smoke-mac.sh <runDir>}"
APP="$RUN/mac/OnePass.app"
DRIVER="$ROOT/build/ux-bench/bin/mac-ax"
SIDEBAR="rx.mac.sidebar"
READY="rx.mac.home"
[ -x "$DRIVER" ] || { echo "driver missing: $DRIVER (run setup.sh --platforms mac)" >&2; exit 1; }
[ -d "$APP" ] || { echo "app missing: $APP" >&2; exit 1; }

OUT="$(mktemp -d)"
trap 'pkill -f "$APP/" 2>/dev/null || true; rm -rf "$OUT"' EXIT

"$APP/Contents/MacOS/OnePass" -OnePassDemoData YES -OnePassRX YES >"$OUT/app.log" 2>&1 &

"$DRIVER" --app "$APP" wait "$SIDEBAR" "${SMOKE_WAIT:-600}"
"$DRIVER" --app "$APP" press sidebar.home
"$DRIVER" --app "$APP" wait "$READY" 30
"$DRIVER" --app "$APP" dump >"$OUT/tree.json"
grep -q "\"$READY\"" "$OUT/tree.json" || { echo "FAIL: $READY not in dump" >&2; exit 1; }
"$DRIVER" --app "$APP" shot "$OUT/home.png"
[ -s "$OUT/home.png" ] || { echo "FAIL: empty screenshot" >&2; exit 1; }
echo "PASS: $READY found, screenshot $(wc -c <"$OUT/home.png" | tr -d ' ') bytes"
