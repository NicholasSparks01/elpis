#!/usr/bin/env python3
"""Make the packages of a release from what has been built. .github/workflows/release.yml runs this; so can you.

    python scripts/package.py            the download for this system, in target/package: a folder, and an archive of it
    python scripts/package.py --sources  elpis-VERSION-guest-sources.tar: the sources that go with every download
    python scripts/package.py --version  print the version

The first takes `cargo build --release --locked` and `scripts/build-guest.sh`, the second `scripts/build-guest.sh
--sources`. A download holds the GPL's programs (the guest's kernel, crun, mkfs), so never publish one without the sources
of the same build of the guest beside it.

It stops if something would be missing or wrong for others: a crate without a licence that we can meet, a program of
another version, or one that needs libraries that not every system has.
"""
import argparse
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/" + os.environ.get("GITHUB_REPOSITORY", "NicholasSparks01/elpis")
WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
SYSTEM, TARGET = ("windows", "x86_64-pc-windows-msvc") if WINDOWS else ("linux", "x86_64-unknown-linux-gnu")
PROGRAMS = [f"elpis{EXE}", f"elpis-shim{EXE}"]
GUEST = ["elpis-kernel-x86_64", "elpis-rootfs-x86_64.erofs"]
# What is asked of us is met by passing on the licence and saying where the source is
MET = {"0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CDLA-Permissive-2.0", "ISC", "MIT", "MPL-2.0", "Unicode-3.0", "Unlicense", "Zlib"}

README = """Elpis {version} for {name} (x86_64)

Keep the files in this folder together. To see whether boxes can run on this computer, open a terminal here and run:

    {run} doctor

Getting started: {repo}/blob/v{version}/docs/getting-started.md

Elpis is under the Apache License 2.0 (LICENSE, NOTICE). What it is built from is under the licences in licenses/. The
guest (elpis-kernel-x86_64 and elpis-rootfs-x86_64.erofs) has programs under the GNU GPL and LGPL in it. Their sources are
in elpis-{version}-guest-sources.tar, beside this download at {repo}/releases/tag/v{version}
"""

SOURCES_README = """The sources of the guest in Elpis {version} (elpis-kernel-x86_64 and elpis-rootfs-x86_64.erofs)

linux/        the kernel, as released, and the configuration it was built with
nerdbox/      containerd/nerdbox: its kernel patches and configuration, and vminitd
crun/         crun, as released
debian/       the source packages of what comes from Debian: mkfs.erofs, mke2fs, and the libraries they and crun use
elpis-guest/  Elpis's own parts, and the Dockerfile, which has every step of the build

To build the guest: docker buildx build elpis-guest --output type=local,dest=out
"""


def stop(why: str):
    raise SystemExit(f"package.py: {why}")


def run(*command: str) -> str:
    return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def version() -> str:
    return re.search(r'^\[workspace\.package\]\s*^version = "([^"]+)"', (ROOT / "Cargo.toml").read_text(encoding="utf-8"), re.M)[1]


# ---------------------------------------------------------------- licences


def can_meet(licence: str) -> bool:
    """Whether an SPDX expression leaves us a choice that is in MET."""
    words = re.findall(r"[()]|[^\s()]+", re.sub(r"\s+WITH\s+", "-WITH-", licence.replace("/", " OR ")))
    return bool(words) and bool(eval(" ".join(w if w in "()" else {"AND": "and", "OR": "or"}.get(w, str(w in MET)) for w in words)))  # only these words


def crates() -> list[dict]:
    """Every crate that is in the programs, with those that are only used to build or test them left out."""
    meta = json.loads(run("cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", TARGET))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] in ("elpis-cli", "elpis-shim")]
    found = set()
    while todo:
        crate = todo.pop()
        if crate not in found:
            found.add(crate)
            todo += [d["pkg"] for d in nodes[crate]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    ours = set(meta["workspace_members"])
    return sorted((packages[i] for i in found - ours), key=lambda p: (p["name"], p["version"]))


def licence_files(crate: dict) -> list[Path]:
    folder = Path(crate["manifest_path"]).parent
    named = lambda d: sorted(f for f in d.iterdir() if f.is_file() and re.match(r"(licen[cs]e|copying|notice|copyright|unlicense)", f.name, re.I))
    # libkrun's crates share the one at the top of their repository
    return named(folder) if crate["source"] else named(ROOT / "third_party/libkrun")


def rust_licences() -> str:
    """One text: what is used, then each licence once, with the crates that come with it."""
    table, texts, bad = [], {}, []
    for crate in crates():
        label, licence = f"{crate['name']} {crate['version']}", crate["license"] or ""
        files = licence_files(crate)
        if not can_meet(licence) or not (files or "Apache-2.0" in licence):
            bad.append(f"{label} ({licence or 'no licence'})")
        source = f"https://crates.io/crates/{crate['name']}/{crate['version']}" if crate["source"] else "https://github.com/containers/libkrun, with the changes in Elpis's patches/libkrun"
        note = "" if files else "; comes without its text, and is used under Apache-2.0 (Elpis's LICENSE has it)"
        table.append(f"{label}: {licence}{note}\n    {source}")
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").strip()
            texts.setdefault(text, []).append(label)
    if bad:
        stop("these crates have licences that this script doesn't know how to meet: " + ", ".join(bad))
    rule = "\n\n" + "-" * 78 + "\n"
    used = "The Rust crates in elpis and elpis-shim, their licences, and where their sources are.\nThe Rust standard library is used under Apache-2.0 too (https://github.com/rust-lang/rust).\n\n"
    return used + "\n".join(table) + "".join(f"{rule}{', '.join(sorted(set(who)))}:\n\n{text}" for text, who in texts.items()) + "\n"


# ---------------------------------------------------------------- the programs


def check_programs(build: Path, newest_glibc: str | None):
    for name in PROGRAMS + GUEST:
        where = build / name
        if not where.exists():
            stop(f"{where} is missing: run `cargo build --release --locked`, and ./scripts/build-guest.sh --install")
    said = run(str(build / PROGRAMS[0]), "--version").strip()
    if said != f"elpis {version()}":
        stop(f"{build / PROGRAMS[0]} says it is {said!r}, not {version()}: build it again")
    for name in PROGRAMS:
        data = (build / name).read_bytes()
        if WINDOWS and re.search(rb"(?i)vcruntime\d+\.dll\0", data):
            stop(f"{name} needs Visual C++'s runtime, which not every Windows has: build it with the flags in .cargo/config.toml (is RUSTFLAGS set?)")
        if not WINDOWS:
            needs = max((int(a), int(b)) for a, b in re.findall(rb"GLIBC_(\d+)\.(\d+)", data))
            print(f"{name} needs glibc {needs[0]}.{needs[1]}")
            if newest_glibc and needs > tuple(map(int, newest_glibc.split("."))):
                stop(f"{name} needs a newer glibc than {newest_glibc}")


# ---------------------------------------------------------------- archives: the same bytes for the same files


def members(folder: Path) -> list[tuple[str, Path, int]]:
    """(name, file, mode), in order."""
    files = sorted((f for f in folder.rglob("*") if f.is_file()), key=lambda f: f.relative_to(folder).as_posix())
    return [(f"{folder.name}/{f.relative_to(folder).as_posix()}", f, 0o755 if f.parent == folder and f.name in PROGRAMS else 0o644) for f in files]


def write_tar(out: Path, mode: str, folder: Path, time: int):
    with tarfile.open(out, mode, format=tarfile.PAX_FORMAT) as tar:
        for name, file, bits in members(folder):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = file.stat().st_size, time, bits
            with file.open("rb") as data:
                tar.addfile(info, data)


def write_zip(out: Path, folder: Path, time: int):
    import datetime

    date = datetime.datetime.fromtimestamp(time, datetime.timezone.utc).timetuple()[:6]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zipped:
        for name, file, bits in members(folder):
            info = zipfile.ZipInfo(name, date)
            info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, bits << 16
            zipped.writestr(info, file.read_bytes())


def fresh(folder: Path) -> Path:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    return folder


def package(build: Path, guest: Path, out: Path, newest_glibc: str | None, time: int) -> Path:
    check_programs(build, newest_glibc)
    if not (guest / "licenses/linux").is_dir():
        stop(f"{guest / 'licenses'} is missing: run ./scripts/build-guest.sh")
    for name in GUEST:
        if (guest / name).read_bytes() != (build / name).read_bytes():
            stop(f"{build / name} isn't the one in {guest}: run ./scripts/build-guest.sh --install")
    folder = fresh(out / f"elpis-{version()}-{SYSTEM}-x86_64")
    for name in PROGRAMS + GUEST:
        shutil.copyfile(build / name, folder / name)
        if name in PROGRAMS:
            (folder / name).chmod(0o755)
    for name in ("LICENSE", "NOTICE"):
        shutil.copyfile(ROOT / name, folder / name)
    shutil.copytree(guest / "licenses", folder / "licenses/guest")
    (folder / "licenses/rust.txt").write_text(rust_licences(), encoding="utf-8", newline="\n")
    readme = README.format(version=version(), name=platform.system(), repo=REPO, run=".\\elpis" if WINDOWS else "./elpis")
    (folder / "README.txt").write_text(readme, encoding="utf-8", newline="\r\n" if WINDOWS else "\n")
    if WINDOWS:
        archive = out / f"{folder.name}.zip"
        write_zip(archive, folder, time)
    else:
        archive = out / f"{folder.name}.tar.gz"
        # Not w:gz, which puts the time of day in
        import gzip

        plain = out / f"{folder.name}.tar"
        write_tar(plain, "w", folder, time)
        with plain.open("rb") as data, archive.open("wb") as raw, gzip.GzipFile("", "wb", 9, raw, mtime=time) as zipped:
            shutil.copyfileobj(data, zipped)
        plain.unlink()
    return archive


def sources(guest: Path, out: Path, time: int) -> Path:
    found = guest / "sources"
    for part in ("linux", "nerdbox", "crun", "debian", "elpis-guest"):
        if not (found / part).is_dir():
            stop(f"{found / part} is missing: run ./scripts/build-guest.sh --sources")
    folder = fresh(out / f"elpis-{version()}-guest-sources")
    shutil.copytree(found, folder, dirs_exist_ok=True)
    (folder / "README.txt").write_text(SOURCES_README.format(version=version()), encoding="utf-8", newline="\n")
    # What is in it is compressed already
    archive = out / f"{folder.name}.tar"
    write_tar(archive, "w", folder, time)
    shutil.rmtree(folder)
    return archive


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--version", action="store_true", help="print the version and stop")
    args.add_argument("--sources", action="store_true", help="package the guest's sources instead")
    args.add_argument("--build", type=Path, default=ROOT / "target/release", help="folder with the programs and the guest")
    args.add_argument("--guest", type=Path, default=ROOT / "guest/out", help="folder that build-guest.sh wrote")
    args.add_argument("--out", type=Path, default=ROOT / "target/package")
    args.add_argument("--newest-glibc", metavar="X.Y", help="stop if a program needs a newer one")
    args = args.parse_args()
    if args.version:
        return print(version())
    args.out.mkdir(parents=True, exist_ok=True)
    time = int(run("git", "log", "-1", "--format=%ct"))
    archive = sources(args.guest, args.out, time) if args.sources else package(args.build, args.guest, args.out, args.newest_glibc, time)
    print(f"{archive} ({archive.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
