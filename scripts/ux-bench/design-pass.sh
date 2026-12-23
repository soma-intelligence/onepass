#!/usr/bin/env bash
# Design pass of the UX bench (iOS only in V1): the RX design UI tests on the Cleon simulator
# across a capture matrix, accessibility audit failures turned into findings, optional dbdiff.
#
#   scripts/ux-bench/design-pass.sh <runDir>
#
# UX_BENCH_CELLS     comma list of cells (<theme>-<size>-<locale>, e.g. light-L-en); default all 8.
# UX_BENCH_PENPOT_DIR  Penpot @3x exports; when set, dbdiff compares them with the light-L-en captures.
# UX_BENCH_DRY=1     logs the commands to <runDir>/design-pass.log and runs none of them.
# The Mac is not covered (RXBridgeUITests is an iOS UI test): see the line written to report.md.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
RUN="${1:?usage: design-pass.sh <runDir>}"
RUN="${RUN%/}"
case "$RUN" in /*) ;; *) RUN="$PWD/$RUN" ;; esac
DRY="${UX_BENCH_DRY:-0}"
REPORT="$RUN/report.md"
LOG="$RUN/logs/design-pass.log"
mkdir -p "$RUN/logs" "$RUN/shots/design" "$RUN/xcresult"
touch "$RUN/findings.jsonl"

note() { echo "$*" >>"$REPORT"; echo "$*" >&2; }
run() {
  echo "+ $*" >>"$LOG"
  if [ "$DRY" = 1 ]; then return 0; fi
  "$@"
}
# shellcheck disable=SC2329  # called through run
heavy() { "$ROOT/scripts/heavy.sh" "$@"; }

note "design pass: iOS only (Mac reviewed from persona captures)"

ALL_CELLS=""
for theme in light dark; do for size in L AX3; do for loc in en fr; do
  ALL_CELLS="$ALL_CELLS $theme-$size-$loc"
done; done; done
if [ -n "${UX_BENCH_CELLS:-}" ]; then CELLS="$(echo "$UX_BENCH_CELLS" | tr ',' ' ')"; else CELLS="$ALL_CELLS"; fi
for cell in $CELLS; do
  case " $ALL_CELLS " in *" $cell "*) ;; *) echo "unknown cell: $cell" >&2; exit 64 ;; esac
done

OS="$(xcrun simctl list devices 2>/dev/null | awk '/^-- iOS/ {v=$2} /Cleon \(/ {print "iOS " v; exit}')"
export UX_BENCH_OS="${OS:-iOS 27.2}"

XB=(xcodebuild -project "$ROOT/apple/OnePass.xcodeproj" -scheme OnePass
  -destination 'platform=iOS Simulator,name=Cleon' -derivedDataPath "$ROOT/apple/DerivedData"
  CODE_SIGN_IDENTITY=-)

if [ "$DRY" != 1 ] && ! xcrun simctl list devices | grep -q "Cleon ("; then
  note "design pass blocked: Cleon simulator missing"; exit 1
fi

if ! run heavy "${XB[@]}" -only-testing:OnePassUITests/RXBridgeUITests build-for-testing >"$RUN/logs/design-build.log" 2>&1; then
  note "design pass blocked: build-for-testing failed, see $RUN/logs/design-build.log"
  exit 1
fi

FAILED=0
for cell in $CELLS; do
  IFS=- read -r theme size loc <<<"$cell"
  case "$size" in L) raw=large ;; AX3) raw=accessibility3 ;; esac
  case "$loc" in en) locale=en_US ;; fr) locale=fr_FR ;; esac
  shots="$RUN/shots/design/$cell"
  bundle="$RUN/xcresult/$cell.xcresult"
  mkdir -p "$shots"
  rm -rf "$bundle"
  echo "cell $cell" >>"$LOG"
  TEST_RUNNER_DB_THEME="$theme" TEST_RUNNER_DB_CONTENT_SIZE="$raw" TEST_RUNNER_DB_LOCALE="$locale" \
  TEST_RUNNER_DB_SCREENSHOT_DIR="$shots" \
    run heavy "${XB[@]}" -only-testing:OnePassUITests/RXBridgeUITests \
      -resultBundlePath "$bundle" test-without-building >"$RUN/logs/design-$cell.log" 2>&1
  rc=$?
  if [ "$DRY" = 1 ]; then continue; fi
  if [ ! -d "$bundle" ]; then
    note "design pass: cell $cell produced no result bundle (exit $rc), see $RUN/logs/design-$cell.log"
    FAILED=$((FAILED + 1)); continue
  fi
  node "$HERE/xcresult-findings.mjs" "$bundle" "$cell" "$RUN" >>"$LOG" 2>&1 \
    || note "design pass: cell $cell findings extraction failed, see $LOG"
done
[ "$FAILED" -eq 0 ] || note "design pass: $FAILED cell(s) without result"

if [ -n "${UX_BENCH_PENPOT_DIR:-}" ]; then
  if [ ! -d "$RUN/shots/design/light-L-en" ]; then
    note "dbdiff skipped: no light-L-en captures"
  else
    out="$RUN/dbdiff"
    run heavy swift run --package-path "$ROOT/apple/Vendor/DesignBridge/DesignBridgeTesting" dbdiff \
      "$UX_BENCH_PENPOT_DIR" "$RUN/shots/design/light-L-en" --out "$out" --report-only >"$RUN/logs/dbdiff.log" 2>&1 \
      || note "dbdiff failed, see $RUN/logs/dbdiff.log"
    if [ -f "$out/report.json" ]; then
      node "$HERE/xcresult-findings.mjs" --dbdiff "$out/report.json" light-L-en "$RUN" >>"$LOG" 2>&1 \
        || note "dbdiff findings extraction failed, see $LOG"
    fi
  fi
else
  note "dbdiff skipped: UX_BENCH_PENPOT_DIR not set"
fi
exit 0
