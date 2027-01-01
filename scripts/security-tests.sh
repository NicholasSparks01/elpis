#!/usr/bin/env bash
# Run the security tests (crates/elpis-security-tests). Without arguments: the ones that need no VM, which also run
# in CI. That includes libkrun's own tests of its shared folders, which cover our patches to them. On Windows, the ones
# that make symlinks say SKIPPED unless this runs elevated or with Developer Mode on.
# With --vm: the ones that boot real VMs (on WHP or KVM, the guest built, `cargo build --release` done).
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
    "")
        cargo test -p elpis-security-tests --release --locked
        # From third_party (scripts/fetch-libkrun.sh), and built outside it
        features=blk,net
        # libkrun's block device tests don't compile on Windows
        [ "$(uname -s)" = Linux ] || features=net
        CARGO_TARGET_DIR="$PWD/target/libkrun" cargo test --manifest-path third_party/libkrun/Cargo.toml -p krun-devices --features "$features" --lib --locked virtio::fs ;;
    --vm) cargo test -p elpis-security-tests --release --locked -- --ignored --test-threads=1 ;;
    *)    echo "usage: $0 [--vm]" >&2; exit 2 ;;
esac
