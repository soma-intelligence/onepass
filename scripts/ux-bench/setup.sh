#!/usr/bin/env bash
# Prepares one UX bench pass: lock, run dir, builds, Cleon simulator, run.json.
#
#   scripts/ux-bench/setup.sh --platforms ios,mac,ext
#
# Prints the run dir on its last stdout line. Exit 3 when another pass holds the lock.
# UX_BENCH_DRY=1 skips builds, simulator and app commands (tests).
# UX_BENCH_BUILD_DIR overrides build/ux-bench (tests).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILD="${UX_BENCH_BUILD_DIR:-$ROOT/build/ux-bench}"
DRY="${UX_BENCH_DRY:-0}"
CLEON_UDID="DFD80D8C-0B24-48E4-BF7E-69F3E173345C"
BUNDLE_ID="me.somalabs.onepass"
EXT_PORT=47950
# shellcheck source=lib/lock.sh
. "$HERE/lib/lock.sh"

PLATFORMS="ios,mac,ext"
while [ $# -gt 0 ]; do
  case "$1" in
    --platforms) PLATFORMS="${2:?--platforms needs a value}"; shift 2 ;;
    *) echo "usage: $0 --platforms ios,mac,ext" >&2; exit 64 ;;
  esac
done

DAY="$(date -u +%Y-%m-%d)"
mkdir -p "$BUILD"
N=$(( $(find "$BUILD" -maxdepth 1 -type d -name "$DAY-*" | wc -l | tr -d ' ') + 1 ))
ID="$DAY-$N"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RUN="$BUILD/$ID"

rc=0
lock_acquire "$BUILD" "$ID" "$STARTED" || rc=$?
[ "$rc" -eq 0 ] || exit "$rc"

OK=0
cleanup() {
  if [ "$OK" -ne 1 ]; then
    bash "$HERE/teardown.sh" "$RUN" >&2 || true
  fi
}
trap cleanup EXIT

mkdir -p "$RUN/shots" "$RUN/video" "$RUN/drafts" "$RUN/logs"
REPORT="$RUN/report.md"
OK_PLATFORMS=()

heavy() { "$ROOT/scripts/heavy.sh" "$@"; }

# blocked <platform> <log>: records the failure, the platform is dropped.
blocked() {
  echo "BLOCKED $1: $2" >>"$REPORT"
  echo "BLOCKED $1: $2" >&2
}

build_ios() {
  local log="$RUN/logs/ios-build.log"
  (
    set -e
    if ! xcrun simctl list devices | grep -q "Cleon ("; then
      echo "Cleon missing, recreating it" >&2
      xcrun simctl create "Cleon" com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro com.apple.CoreSimulator.SimRuntime.iOS-27-2
    fi
    heavy make -C "$ROOT/apple" core
    heavy xcodebuild -project "$ROOT/apple/OnePass.xcodeproj" -scheme OnePass \
      -destination 'platform=iOS Simulator,name=Cleon' -derivedDataPath "$ROOT/apple/DerivedData" \
      CODE_SIGN_IDENTITY=- build
    app="$(find "$ROOT/apple/DerivedData/Build/Products/Debug-iphonesimulator" -maxdepth 1 -name 'OnePass.app' | head -1)"
    [ -n "$app" ] || { echo "OnePass.app not found in Debug-iphonesimulator" ; exit 1; }
    xcrun simctl boot "Cleon" 2>/dev/null || true
    xcrun simctl bootstatus "Cleon" -b >/dev/null
    xcrun simctl uninstall "Cleon" "$BUNDLE_ID" 2>/dev/null || true
    xcrun simctl install "Cleon" "$app"
  ) >"$log" 2>&1
}

build_mac() {
  local log="$RUN/logs/mac-build.log"
  (
    set -e
    heavy make -C "$ROOT/apple" build-mac
    app="$(find "$ROOT/apple/DerivedData/Build/Products/Debug" -maxdepth 1 -name 'OnePass.app' | head -1)"
    [ -n "$app" ] || { echo "OnePass.app not found in Debug"; exit 1; }
    mkdir -p "$RUN/mac"
    ditto "$app" "$RUN/mac/OnePass.app"
  ) >"$log" 2>&1
}

build_ext() {
  local log="$RUN/logs/ext-build.log"
  (
    set -e
    if [ ! -d "$ROOT/extension/node_modules" ]; then
      npm --prefix "$ROOT/extension" ci
    fi
    npm --prefix "$ROOT/extension" run build
    cd "$ROOT/core"
    heavy cargo build --locked -p onepass-native-host
  ) >"$log" 2>&1
}

IFS=',' read -r -a REQUESTED <<<"$PLATFORMS"
for p in "${REQUESTED[@]}"; do
  case "$p" in ios|mac|ext) ;; *) echo "unknown platform: $p" >&2; exit 64 ;; esac
  if [ "$DRY" = 1 ]; then
    OK_PLATFORMS+=("$p")
    continue
  fi
  if "build_$p"; then
    OK_PLATFORMS+=("$p")
  else
    blocked "$p" "$RUN/logs/$p-build.log"
  fi
done

has() { local x; for x in "${OK_PLATFORMS[@]:-}"; do [ "$x" = "$1" ] && return 0; done; return 1; }
MAC_APP=null
if has mac; then MAC_APP="\"$RUN/mac/OnePass.app\""; fi
PLAT_JSON="$(printf '"%s",' "${OK_PLATFORMS[@]:-}")"
PLAT_JSON="[${PLAT_JSON%,}]"
[ "${#OK_PLATFORMS[@]}" -gt 0 ] || PLAT_JSON="[]"
SHA="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"

cat >"$RUN/run.json" <<JSON
{
  "id": "$ID",
  "sha": "$SHA",
  "platforms": $PLAT_JSON,
  "started": "$STARTED",
  "cleonUdid": "$CLEON_UDID",
  "macApp": $MAC_APP,
  "extPort": $EXT_PORT
}
JSON

OK=1
echo "$RUN"
