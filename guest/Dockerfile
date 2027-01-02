# syntax=docker/dockerfile:1
#
# elpis's guest: the VM kernel (elpis-kernel-x86_64, an ELF vmlinux) and the VM root filesystem
# (elpis-rootfs-x86_64.erofs: vminitd + crun), built from containerd/nerdbox at a pinned commit.
#
#   docker buildx build guest --output type=local,dest=guest/out
#
# (scripts/build-guest.sh does that and copies the results beside elpis-shim.exe.) With them come the licences of what is
# in them (licenses/). The `sources` target has the sources that the GPL and LGPL parts ask to be given with them.

ARG NERDBOX_REV=1489d09ba60d5b204246b9ed3caf8dfbf33c1e55
ARG GO_IMAGE=golang:1.26.3-bookworm
ARG KERNEL_VERSION=6.12.44
# From https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
ARG KERNEL_SHA256=b650210ed3027b224969d148aa377452a9aad3ae7f2851abedd31adfef16bdae
ARG CRUN_VERSION=1.24
ARG CRUN_SHA256=90b6e33a6400ba5355eed6efc46a4c890e48e6c96d99d2bbc7fe92803bdfce52

FROM ${GO_IMAGE} AS base
ENV DEBIAN_FRONTEND=noninteractive

# ---- containerd/nerdbox sources (kernel config + patches, vminitd) ----
FROM base AS nerdbox-src
ARG NERDBOX_REV
WORKDIR /src
RUN git init -q . && git remote add origin https://github.com/containerd/nerdbox.git \
    && git fetch -q --depth 1 origin "${NERDBOX_REV}" && git checkout -q FETCH_HEAD \
    && git archive --prefix=nerdbox/ -o /nerdbox.tar.gz FETCH_HEAD

FROM base AS kernel-src
ARG KERNEL_VERSION
ARG KERNEL_SHA256
WORKDIR /src
RUN wget -q "https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_VERSION%%.*}.x/linux-${KERNEL_VERSION}.tar.xz" \
    && echo "${KERNEL_SHA256}  linux-${KERNEL_VERSION}.tar.xz" | sha256sum -c -

FROM base AS crun-src
ARG CRUN_VERSION
ARG CRUN_SHA256
WORKDIR /src
RUN wget -q "https://github.com/containers/crun/releases/download/${CRUN_VERSION}/crun-${CRUN_VERSION}.tar.gz" \
    && echo "${CRUN_SHA256}  crun-${CRUN_VERSION}.tar.gz" | sha256sum -c -

# ---- kernel ----
FROM base AS kernel-build
RUN --mount=type=cache,sharing=locked,id=nb-kernel-apt,target=/var/cache/apt \
    apt-get update && apt-get install -y --no-install-recommends \
        build-essential libncurses-dev flex bison libssl-dev libelf-dev bc cpio wget xz-utils pahole
# Which of nerdbox's configs to start from
ARG KERNEL_BASE_CONFIG=6.12.44
WORKDIR /usr/src
RUN --mount=type=bind,from=kernel-src,source=/src,target=/tmp/kernel \
    mkdir linux && tar -C linux --strip-components=1 -xf /tmp/kernel/linux-*.tar.xz
COPY --from=nerdbox-src /src/kernel /nerdbox-kernel
COPY kernel/ /guest-kernel/
WORKDIR /usr/src/linux
RUN <<EOT
    set -e
    cp "/nerdbox-kernel/config-${KERNEL_BASE_CONFIG}-x86_64" .config
    # nerdbox's patches (vsock datagrams, TSI), then ours for this kernel version, if any
    for p in /nerdbox-kernel/patches/*.patch /guest-kernel/patches/*.patch; do
        [ -f "$p" ] && patch -p1 --fuzz=0 < "$p"
    done
    # Our config changes on top of nerdbox's
    ./scripts/kconfig/merge_config.sh -m .config /guest-kernel/elpis.config
    make olddefconfig
    # Every option we asked for must have survived olddefconfig
    grep -E '^CONFIG_' /guest-kernel/elpis.config | while read -r want; do
        grep -qx "$want" .config || { echo "kernel config: $want did not stick"; exit 1; }
    done
EOT
RUN make -j"$(nproc)" vmlinux && mkdir -p /build /licenses/linux && cp vmlinux /build/elpis-kernel-x86_64 \
    && cp COPYING LICENSES/preferred/GPL-2.0 LICENSES/exceptions/Linux-syscall-note /licenses/linux/ && cp .config /build/kernel.config

# ---- vminitd ----
FROM base AS vminitd-build
COPY --from=nerdbox-src /src /go/src/github.com/containerd/nerdbox
WORKDIR /go/src/github.com/containerd/nerdbox
# elpis's own vminitd plugins (guest/vminitd/*), compiled in beside upstream's
COPY vminitd/ plugins/elpis/
RUN for p in plugins/elpis/*/; do \
        name=$(basename "$p"); \
        sed -i "s#^\t_ \"github.com/containerd/nerdbox/plugins/vminit/task\"#&\n\t_ \"github.com/containerd/nerdbox/plugins/elpis/${name}\"#" cmd/vminitd/main.go; \
        grep -q "plugins/elpis/${name}\"" cmd/vminitd/main.go || { echo "couldn't add plugin ${name}"; exit 1; }; \
    done
RUN --mount=type=cache,target=/root/.cache/go-build,id=nb-vminitd \
    go build -o /build/vminitd -ldflags '-extldflags "-static" -s -w' -tags 'osusergo netgo static_build no_grpc' ./cmd/vminitd
# The licences of every module in it, of nerdbox and of Go itself (which elpis-mkfs has in it too)
RUN <<EOT
    set -e
    keep() { # NAME FOLDER
        mkdir -p "/licenses/go/$1"
        find "$2" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \) -exec cp -t "/licenses/go/$1" {} +
        [ -n "$(ls "/licenses/go/$1")" ] || { echo "$1 has no licence file in $2"; exit 1; }
    }
    keep go /usr/local/go
    # nerdbox has the modules it uses in vendor/, and is the one without a version
    go list -deps -tags 'osusergo netgo static_build no_grpc' -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./cmd/vminitd | sort -u | grep . > /tmp/modules
    while read -r module version; do
        if [ -n "$version" ]; then keep "$module@$version" "vendor/$module"; else keep "$module" .; fi
    done < /tmp/modules
EOT

# ---- crun ----
# From source, static: one that somebody else has built has libraries in it whose exact sources we couldn't give
FROM debian:trixie-slim AS crun-build
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential pkg-config python3 libcap-dev libseccomp-dev libyajl-dev && rm -rf /var/lib/apt/lists/*
COPY --from=crun-src /src/ /src/
WORKDIR /src/crun
RUN <<EOT
    set -e
    tar -xf /src/crun-*.tar.gz --strip-components=1
    # Debian's name for the static one
    ln -s libyajl_s.a /usr/lib/x86_64-linux-gnu/libyajl.a
    ./configure --disable-systemd --enable-static --disable-shared
    # Headers that the rest needs, which its rules don't wait for
    make -j"$(nproc)" -C libocispec libocispec.la
    make git-version.h
    make -j"$(nproc)" CRUN_LDFLAGS=-all-static crun
    ! ldd crun || { echo "crun isn't static"; exit 1; }
    ./crun --version
    strip crun
    mkdir -p /build /licenses/crun && cp crun /build/ && cp COPYING COPYING.libcrun /licenses/crun/
EOT
# The packages that have a part in it, as `binary source source-version`
RUN dpkg-query -W -f='${Package} ${source:Package} ${source:Version}\n' libc6-dev libgcc-14-dev libcap-dev libseccomp-dev libyajl-dev > /build/packages \
    && while read -r package _; do mkdir -p "/licenses/debian/$package" && cp -L "/usr/share/doc/$package/copyright" "/licenses/debian/$package/"; done < /build/packages

# ---- mkfs tools for the tools VM (elpis-mkfs): erofs-utils ≥ 1.7 for --tar, so Debian trixie ----
FROM debian:trixie-slim AS mkfs-tools
RUN apt-get update && apt-get install -y --no-install-recommends erofs-utils e2fsprogs && rm -rf /var/lib/apt/lists/*
# The two binaries and every shared library they load, at the same paths
RUN set -e; mkdir /out; \
    for bin in /usr/bin/mkfs.erofs /usr/sbin/mke2fs; do \
        cp --parents "$bin" /out; \
        ldd "$bin" | grep -oE '/[^ ]+' | while read -r lib; do cp --parents -L "$lib" /out; done; \
    done; \
    # glibc dlopens libgcc_s for pthread_exit (mkfs.erofs is multithreaded); ldd doesn't list it
    cp --parents -L /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 /out; \
    mkdir -p /out/etc && cp /etc/mke2fs.conf /out/etc/
# The packages these files are from, as in crun-build
RUN <<EOT
    set -e
    mkdir /build
    find /out -type f -printf '/%P\n' | while read -r file; do
        dpkg -S "$(realpath "$file")" > /tmp/owner || { echo "no package has $file"; exit 1; }
        cut -d: -f1 /tmp/owner
    done | sort -u | xargs dpkg-query -W -f='${Package} ${source:Package} ${source:Version}\n' > /build/packages
    while read -r package _; do mkdir -p "/licenses/debian/$package" && cp -L "/usr/share/doc/$package/copyright" "/licenses/debian/$package/"; done < /build/packages
    # What those files refer to
    cp -rL /usr/share/common-licenses /licenses/debian/
EOT

FROM base AS elpis-mkfs-build
COPY tools/elpis-mkfs/ /src/
WORKDIR /src
RUN CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o /build/elpis-mkfs main.go

# ---- the VM rootfs ----
FROM debian:trixie-slim AS rootfs-build
RUN apt-get update && apt-get install -y --no-install-recommends erofs-utils && rm -rf /var/lib/apt/lists/*
WORKDIR /rootfs
RUN mkdir -p dev etc proc run sbin sys tmp var && ln -s /run var/run
COPY --from=vminitd-build /build/vminitd sbin/vminitd
COPY --from=crun-build /build/crun sbin/crun
COPY --from=elpis-mkfs-build /build/elpis-mkfs sbin/elpis-mkfs
COPY --from=mkfs-tools /out/ ./
RUN chmod 0755 sbin/vminitd sbin/crun sbin/elpis-mkfs && mkdir /build && mkfs.erofs -zlz4 /build/elpis-rootfs-x86_64.erofs .

# ---- the sources of the GPL and LGPL parts: `--target sources` ----
# The Debian packages' are those of the very versions above. If Debian has replaced one since that step was cached, this
# fails: build both again with --no-cache.
FROM debian:trixie-slim AS source-packages
COPY --from=mkfs-tools /build/packages /tmp/mkfs
COPY --from=crun-build /build/packages /tmp/crun
RUN <<EOT
    set -e
    sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
    apt-get update
    mkdir /sources && cd /sources
    cat /tmp/mkfs /tmp/crun | cut -d' ' -f2- | sort -u > versions.txt
    while read -r package version; do
        apt-get source --download-only "$package=$version"
        [ -n "$(ls "${package}_"*.dsc)" ] || { echo "no source of $package $version"; exit 1; }
    done < versions.txt
EOT

FROM scratch AS sources
COPY --from=kernel-src /src/ /linux/
COPY --from=kernel-build /build/kernel.config /linux/
COPY --from=crun-src /src/ /crun/
COPY --from=source-packages /sources/ /debian/
# nerdbox's kernel patches and config, and vminitd
COPY --from=nerdbox-src /nerdbox.tar.gz /nerdbox/
# This file, which says how it's all built, and our own parts
COPY . /elpis-guest/

FROM scratch
COPY --from=kernel-build /licenses/ /licenses/
COPY --from=vminitd-build /licenses/ /licenses/
COPY --from=crun-build /licenses/ /licenses/
COPY --from=mkfs-tools /licenses/ /licenses/
COPY --from=kernel-build /build/elpis-kernel-x86_64 /
COPY --from=rootfs-build /build/elpis-rootfs-x86_64.erofs /
