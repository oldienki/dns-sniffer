#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

STRICT="${STRICT:-0}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

skip_or_fail() {
    if [ "$STRICT" = "1" ]; then
        fail "$*"
    fi
    echo "SKIP: $*" >&2
}

echo "== Stage 1: formatting and linting =="
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings

echo "== Stage 2: feature-matrix tests =="
cargo test --no-default-features
cargo test --all-features

echo "== Stage 3: network-namespace socket test =="
if ! command -v unshare >/dev/null 2>&1; then
    skip_or_fail "unshare is not installed"
elif ! command -v ip >/dev/null 2>&1; then
    skip_or_fail "iproute2 is not installed"
elif timeout 5 unshare -Urn bash -c 'ip link add probe-br type bridge && ip link del probe-br' >/dev/null 2>&1; then
    cargo test --all-features --test socket_privileged --no-run
    if ! timeout 120 unshare -Urn bash -c '
        set -e
        ip link set lo up
        export DNS_SNIFFER_PRIVILEGED_TEST=1
        export CARGO_NET_OFFLINE=true
        cargo test --offline --all-features --test socket_privileged -- --nocapture
    '; then
        fail "privileged namespace socket test failed"
    fi
else
    skip_or_fail "user/network namespace creation is unavailable (unshare -Urn failed)"
fi

echo "PASS: all enabled verification stages completed"
