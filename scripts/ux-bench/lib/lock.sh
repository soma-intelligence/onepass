#!/usr/bin/env bash
# Lock of a UX bench pass: the directory $BUILD/.lock, created atomically by mkdir.
# Holder file: "<run id> <ISO start>". Sourced by setup.sh and teardown.sh.

UX_BENCH_STALE_SECONDS="${UX_BENCH_STALE_SECONDS:-21600}"

# ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ) to epoch seconds; prints nothing when unparsable.
ux_iso_to_epoch() {
  date -j -u -f "%Y-%m-%dT%H:%M:%SZ" "$1" +%s 2>/dev/null || date -u -d "$1" +%s 2>/dev/null || true
}

# lock_acquire <build dir> <run id> <ISO start>
# Returns 0 when taken, 3 when held (holder printed on stderr and stdout).
lock_acquire() {
  local build="$1" id="$2" started="$3" lock holder hstart epoch now
  lock="$build/.lock"
  mkdir -p "$build"
  if [ -d "$lock" ]; then
    holder="$(cat "$lock/holder" 2>/dev/null || true)"
    hstart="${holder#* }"
    epoch="$(ux_iso_to_epoch "$hstart")"
    now="$(date -u +%s)"
    if [ -n "$epoch" ] && [ $((now - epoch)) -gt "$UX_BENCH_STALE_SECONDS" ]; then
      echo "stale lock removed (holder: $holder)" >&2
      rm -rf "$lock"
    fi
  fi
  if ! mkdir "$lock" 2>/dev/null; then
    holder="$(cat "$lock/holder" 2>/dev/null || echo unknown)"
    echo "UX bench already running. Holder: $holder" >&2
    echo "UX bench already running. Holder: $holder"
    return 3
  fi
  printf '%s %s\n' "$id" "$started" >"$lock/holder"
}

# lock_release <build dir>
lock_release() {
  rm -rf "$1/.lock"
}
