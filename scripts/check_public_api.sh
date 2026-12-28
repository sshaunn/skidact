#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TOOLCHAIN="${NIGHTLY_TOOLCHAIN:-nightly-2026-11-25}"

if [[ "$(uname -s)" == "Darwin" ]] && [[ -z "${SDKROOT:-}" ]]; then
    if [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk" ]]; then
        export SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
    elif [[ -d "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk" ]]; then
        export SDKROOT="/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
    fi
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

DRIFT=0

check_snapshot() {
    local snapshot_name="$1"
    shift
    local expected="api-snapshots/${snapshot_name}"
    local actual="${TMP_DIR}/${snapshot_name}"

    if [[ ! -f "$expected" ]]; then
        echo "ERROR: missing snapshot file: $expected" >&2
        DRIFT=1
        return
    fi

    echo "Checking public API snapshot: ${snapshot_name} ($*)"
    cargo "+${TOOLCHAIN}" public-api "$@" --simplified > "$actual"

    if ! diff -u "$expected" "$actual"; then
        echo "ERROR: public API drift detected for ${snapshot_name}" >&2
        DRIFT=1
    fi
}

MODE="${1:-all}"

check_train1() {
    check_snapshot "core_all.txt" -p skidact-core --all-features
    check_snapshot "net_all.txt" -p skidact-net --all-features
}

check_train2() {
    if [[ "$(uname -s)" == "Darwin" ]]; then
        check_snapshot "os_all.txt" -p skidact-os --all-features
        check_snapshot "os_default.txt" -p skidact-os
    elif [[ "$(uname -s)" == "Linux" ]]; then
        check_snapshot "os_linux_all.txt" -p skidact-os --all-features
        check_snapshot "os_linux_default.txt" -p skidact-os
    else
        echo "Skipping os_*.txt on $(uname -s) (platform-specific OS bindings verified in verify-macos and verify-linux)."
    fi
}

case "$MODE" in
    --train1) check_train1 ;;
    --train2) check_train2 ;;
    *) check_train1; check_train2 ;;
esac

if [[ "$DRIFT" -ne 0 ]]; then
    echo "Public API check FAILED. Update snapshots intentionally if SemVer-approved." >&2
    exit 1
fi

echo "Public API check PASSED."
