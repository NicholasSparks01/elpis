#!/usr/bin/env bash
# Run the security tests (crates/elpis-security-tests). Without arguments: the ones that need no VM, which also run
# in CI. With --vm: the ones that boot real VMs (Windows with WHP, the guest built, `cargo build --release` done).
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
    "")   cargo test -p elpis-security-tests --release --locked ;;
    --vm) cargo test -p elpis-security-tests --release --locked -- --ignored --test-threads=1 ;;
    *)    echo "usage: $0 [--vm]" >&2; exit 2 ;;
esac
