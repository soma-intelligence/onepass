#!/usr/bin/env bash
# Lock of a UX bench pass: the directory $BUILD/.lock, created atomically by mkdir.
# Holder file: "<run id> <ISO start>". Sourced by setup.sh and teardown.sh.

UX_BENCH_STALE_SECONDS="${UX_BENCH_STALE_SECONDS:-21600}"

# ISO 8601 UTC (YYYY-MM-DDTHH:MM:SSZ) to epoch seconds; prints nothing when unparsable.
ux_iso_to_epoch() {
  date -j -u -f "%Y-%m-%dT%H:%M:%SZ" "$1" +%s 2>/dev/null || date -u -d "$1" +%s 2>/dev/null || true
}

# mtime of a path in epoch seconds (BSD stat, then GNU).
ux_mtime() { stat -f %m "$1" 2>/dev/null || stat -c %Y "$1" 2>/dev/null || echo 0; }

# lock_acquire <build dir> <run id> <ISO start>
# Returns 0 when taken, 3 when held (holder printed on stderr and stdout).
# A stale lock (holder older than 6 h; an unparsable holder counts only when the lock
# dir itself is older) is renamed away atomically, so only one setup can win the race.
lock_acquire() {
  local build="$1" id="$2" started="$3" lock holder hstart epoch now stale=0 aside seen
  lock="$build/.lock"
  mkdir -p "$build"
  if [ -d "$lock" ]; then
    holder="$(cat "$lock/holder" 2>/dev/null || true)"
    hstart="${holder#* }"
    epoch="$(ux_iso_to_epoch "$hstart")"
    now="$(date -u +%s)"
    if [ -z "$epoch" ]; then epoch="$(ux_mtime "$lock")"; fi
    if [ $((now - epoch)) -gt "$UX_BENCH_STALE_SECONDS" ]; then stale=1; fi
    if [ "$stale" -eq 1 ]; then
      aside="$build/.lock.stale.$$.$RANDOM"
      if mv "$lock" "$aside" 2>/dev/null; then
        seen="$(cat "$aside/holder" 2>/dev/null || true)"
        if [ "$seen" = "$holder" ]; then
          echo "stale lock removed (holder: $holder)" >&2
          rm -rf "$aside"
        else
          # Someone replaced the lock between our read and the rename: put it back.
          mv "$aside" "$lock" 2>/dev/null || rm -rf "$aside"
        fi
      fi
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

# lock_holder_id <build dir>: run id of the holder, empty when no lock.
lock_holder_id() {
  local h
  h="$(cat "$1/.lock/holder" 2>/dev/null || true)"
  echo "${h%% *}"
}

# lock_release <build dir>
lock_release() {
  rm -rf "$1/.lock"
}
