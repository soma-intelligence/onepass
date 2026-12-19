#!/usr/bin/env bash
# Ends a UX bench pass: Cleon shut down, Mac copy quit, extension host stopped, lock removed.
# Idempotent; every step ignores "already stopped".
#
#   scripts/ux-bench/teardown.sh <runDir>
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/lock.sh
. "$HERE/lib/lock.sh"
RUN="${1:?usage: teardown.sh <runDir>}"
RUN="${RUN%/}"
BUILD="$(dirname "$RUN")"

if [ "${UX_BENCH_DRY:-0}" != 1 ]; then
  xcrun simctl shutdown "Cleon" 2>/dev/null || true
  pkill -f "$RUN/mac/" 2>/dev/null || true
fi

if [ -f "$RUN/ext.pid" ]; then
  pid="$(cat "$RUN/ext.pid" 2>/dev/null || true)"
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
fi

lock_release "$BUILD"
exit 0
