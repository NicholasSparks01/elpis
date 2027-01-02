#!/usr/bin/env bash
# Build elpis's guest kernel and VM rootfs (guest/Dockerfile) with Docker into guest/out.
# With --install, also put them beside elpis-shim.exe in target/release and target/debug, where the shim
# prefers them over Docker Sandboxes' copies. With --sources, also get the sources of its GPL and LGPL parts (about 300 MB,
# in guest/out/sources), which must go wherever the built guest goes. Other arguments go to `docker buildx build`.
set -euo pipefail
cd "$(dirname "$0")/.."
install=false
sources=false
args=()
for a in "$@"; do
    case "$a" in
        --install) install=true ;;
        --sources) sources=true ;;
        *) args+=("$a") ;;
    esac
done
docker buildx build guest --output type=local,dest=guest/out "${args[@]}"
if $sources; then
    rm -rf guest/out/sources
    docker buildx build guest --target sources --output type=local,dest=guest/out/sources "${args[@]}"
fi
ls -l guest/out
if $install; then
    for dir in target/release target/debug; do
        if [ -d "$dir" ]; then
            cp guest/out/elpis-kernel-x86_64 guest/out/elpis-rootfs-x86_64.erofs "$dir/"
            echo "installed into $dir"
        fi
    done
fi
