#!/usr/bin/env bash
# Full local verification for Linux (including WSL2) and macOS.
#
#   scripts/verify-unix.sh
#
# Non-interactive. Runs the protected-input check, formatting, the build, the
# three strict Clippy graphs and the three test graphs (default workspace,
# engine test-support, platform native-test-hooks) with one harness thread,
# and the Python suites.
# Every step runs even after a failure; a short summary follows and the exit
# status is non-zero if any step failed. Prerequisites are the README's:
# the pinned Rust toolchain, a C toolchain (`cc`), and Python 3.
#
# Each suite uses a short, physical temporary directory and receipts its cleanup.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2
PYTHON="${PYTHON:-python3}"
RESULTS=""
FAILED=0
RECORDED_STEPS=()
ACTIVE_TMP=""
ACTIVE_SUITE=""

record() { # name status elapsed-seconds
    RECORDED_STEPS+=("$1")
    RESULTS="${RESULTS}$(printf '%-6s %5ss %s' "$2" "$3" "$1")
"
    [ "$2" = PASS ] || FAILED=$((FAILED + 1))
}

step() { # name command...
    local name="$1"
    shift
    local started=$SECONDS
    echo "==> $name"
    if "$@"; then
        record "$name" PASS "$((SECONDS - started))"
    else
        record "$name" FAIL "$((SECONDS - started))"
    fi
}

sweep() {
    local directory="$ACTIVE_TMP" suite="$ACTIVE_SUITE" started=$SECONDS
    local status=0
    [ -n "$directory" ] || return 0
    ACTIVE_TMP=""
    echo "Cleanup $suite: process scan"
    "$PYTHON" -B scripts/verify_unix_cleanup.py sweep "$directory" "$TARGET" "$directory/processes.json" ||
        status=$?
    # A generated, non-symlinked child of the physical temporary base only.
    if [[ "$directory" == "$TMP_BASE"/d3d.?????? ]] && [ ! -L "$directory" ] &&
        rm -rf -- "$directory" && [ ! -e "$directory" ]; then
        echo "Cleanup $suite: temporary directory removed"
    else
        echo "Cleanup $suite: temporary directory removal failed"
        status=2
    fi
    if [ "$status" -eq 0 ]; then
        record "$suite cleanup" PASS "$((SECONDS - started))"
    else
        record "$suite cleanup" FAIL "$((SECONDS - started))"
    fi
}

scoped_step() {
    local name="$1"
    shift
    local started=$SECONDS
    ACTIVE_SUITE="$name"
    ACTIVE_TMP="$(mktemp -d "$TMP_BASE/d3d.XXXXXX")" || {
        record "$name" FAIL "$((SECONDS - started))"
        echo "Cleanup $name: no temporary scope allocated"
        record "$name cleanup" FAIL 0
        return
    }
    if "$PYTHON" -B scripts/verify_unix_cleanup.py snapshot "$ACTIVE_TMP" "$TARGET" "$ACTIVE_TMP/processes.json"; then
        TMPDIR="$ACTIVE_TMP" step "$name" "$@"
    else
        record "$name" FAIL "$((SECONDS - started))"
    fi
    sweep
}

rust_graph() {
    local output="$ACTIVE_TMP/cargo-test.log" status=0
    cargo test "$@" --locked -- --test-threads=1 2>&1 | tee "$output" || status=$?
    "$PYTHON" -B scripts/verify_suites.py rust-summary < "$output" && [ "$status" -eq 0 ]
}

trap sweep EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Keep socket paths within macOS's sockaddr_un capacity. Use the physical path
# because engine-owned roots refuse symlinked ancestors.
TMP_BASE="$(cd /tmp && pwd -P)" || exit 2

echo "Host: $(uname -srm)"
echo "Revision: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
echo "Cargo.lock SHA-256: $(shasum -a 256 Cargo.lock)"
cargo --version
"$PYTHON" --version

TARGET="$(cargo metadata --format-version 1 --no-deps --locked 2>/dev/null |
    "$PYTHON" -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')" || TARGET=""
if [ -z "$TARGET" ]; then
    echo "cannot resolve the Cargo target directory (cargo metadata / $PYTHON)"
    echo "Cleanup: no temporary scope allocated"
    exit 2
fi

step "protected inputs" "$PYTHON" -B scripts/verify_protected_inputs.py
scoped_step "Python adapter host" "$PYTHON" -B scripts/verify_suites.py python dissect3d_adapter_host/tests
scoped_step "Python conformance" "$PYTHON" -B scripts/verify_suites.py python dissect3d_conformance/tests
scoped_step "Python client" "$PYTHON" -B scripts/verify_suites.py python dissect3d_client/tests
scoped_step "Adapter packaging" "$PYTHON" -B scripts/verify_suites.py python adapters/partcrafter/packaging/tests
scoped_step "Python verifier" "$PYTHON" -B scripts/verify_suites.py python scripts/tests
step "fmt" cargo fmt --all -- --check
step "build workspace" cargo build --workspace --locked
step "build test-support examples" \
    cargo build -p dissect3d-engine --features test-support --examples --locked
step "clippy default" cargo clippy --workspace --all-targets --locked -- -D warnings
step "clippy engine test-support" cargo clippy -p dissect3d-engine --all-targets \
    --features test-support --locked -- -D warnings
step "clippy platform native-test-hooks" cargo clippy -p dissect3d-platform --all-targets \
    --features native-test-hooks --locked -- -D warnings

export DISSECT3D_TEST_ENGINE="$TARGET/debug/dissect3d-engine"
export DISSECT3D_TEST_PYTHON="$PYTHON"
export DISSECT3D_TEST_CLI="$TARGET/debug/dissect3d"
export DISSECT3D_TEST_DISCOVERY_ENGINE="$TARGET/debug/examples/discovery_test_host"
export DISSECT3D_TEST_SUBMISSION_ENGINE="$TARGET/debug/examples/submission_test_host"
export DISSECT3D_TEST_SUBMISSION_TOOL="$TARGET/debug/examples/submission_fixture_tool"
export DISSECT3D_TEST_EXECUTION_ENGINE="$TARGET/debug/examples/execution_test_host"
export DISSECT3D_TEST_EXECUTION_TOOL="$TARGET/debug/examples/execution_fixture_tool"

step "fixture binary SHA-256" shasum -a 256 "$DISSECT3D_TEST_ENGINE" "$DISSECT3D_TEST_CLI" \
    "$DISSECT3D_TEST_DISCOVERY_ENGINE" "$DISSECT3D_TEST_SUBMISSION_ENGINE" \
    "$DISSECT3D_TEST_SUBMISSION_TOOL" "$DISSECT3D_TEST_EXECUTION_ENGINE" "$DISSECT3D_TEST_EXECUTION_TOOL"

scoped_step "tests default workspace" rust_graph --workspace --all-targets
scoped_step "tests engine test-support" rust_graph -p dissect3d-engine --features test-support --lib --tests
scoped_step "tests platform native-test-hooks" rust_graph -p dissect3d-platform --features native-test-hooks \
    --lib --tests

# Detect an omitted or duplicate required step as well as failed commands.
REQUIRED_STEPS=(
    "protected inputs" "Python adapter host" "Python adapter host cleanup"
    "Python conformance" "Python conformance cleanup" "Python client" "Python client cleanup"
    "Adapter packaging" "Adapter packaging cleanup" "Python verifier" "Python verifier cleanup"
    "fmt" "build workspace" "build test-support examples" "clippy default"
    "clippy engine test-support" "clippy platform native-test-hooks" "fixture binary SHA-256"
    "tests default workspace" "tests default workspace cleanup"
    "tests engine test-support" "tests engine test-support cleanup"
    "tests platform native-test-hooks" "tests platform native-test-hooks cleanup"
)
if [ "${RECORDED_STEPS[*]}" != "${REQUIRED_STEPS[*]}" ]; then
    echo "Missing, duplicate or reordered verifier step"
    record "required steps" FAIL 0
fi

echo
echo "Summary ($(uname -s) $(uname -m)):"
printf '%s' "$RESULTS"
if [ "$FAILED" -ne 0 ]; then
    echo "FAILED: $FAILED step(s)"
    exit 1
fi
echo "ALL PASSED"
