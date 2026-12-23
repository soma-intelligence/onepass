#!/usr/bin/env bash
# Ends a UX bench pass: Cleon shut down, Mac copy quit, extension host stopped, lock removed.
# Idempotent; every step ignores "already stopped".
#
#   scripts/ux-bench/teardown.sh <runDir>
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/ux-bench/lib/lock.sh
. "$HERE/lib/lock.sh"
RUN="${1:?usage: teardown.sh <runDir>}"
RUN="${RUN%/}"
case "$RUN" in /*) ;; *) RUN="$PWD/$RUN" ;; esac
BUILD="$(dirname "$RUN")"
RUN_ID="$(basename "$RUN")"

# This run's own processes are always stopped.
if [ "${UX_BENCH_DRY:-0}" != 1 ]; then
  pkill -f "$RUN/mac/" 2>/dev/null || true
fi
if [ -f "$RUN/ext.pid" ]; then
  pid="$(cat "$RUN/ext.pid" 2>/dev/null || true)"
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
fi

# Cleon and the lock belong to the lock holder: touch them only for that run (or when no
# lock exists at all).
HOLDER_ID="$(lock_holder_id "$BUILD")"
if [ -n "$HOLDER_ID" ] && [ "$HOLDER_ID" != "$RUN_ID" ]; then
  echo "teardown $RUN_ID: lock belongs to $HOLDER_ID, Cleon and lock left alone" >&2
  exit 0
fi
if [ "${UX_BENCH_DRY:-0}" != 1 ]; then
  xcrun simctl shutdown "Cleon" 2>/dev/null || true
fi
lock_release "$BUILD"
exit 0
