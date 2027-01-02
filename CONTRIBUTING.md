# Contributing to Elpis

Thanks for helping. Bug reports, fixes, docs and features are all welcome.

## Before you start

- For anything larger than a small fix, open an issue first to agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.
- Read [docs/architecture.md](docs/architecture.md) for how the pieces fit, and [docs/vmm.md](docs/vmm.md) before touching the shim or libkrun patches.

## Setting up

Follow [Getting started](docs/getting-started.md): fetch libkrun, build, build the guest. To run boxes you need Windows with Windows Hypervisor Platform, or Linux on x86_64 with KVM. Linux support is new; [what differs there](docs/architecture.md#host-operating-systems).

## Checks

Run these before opening a pull request; CI runs the same on Windows and Linux:

```bash
cargo build --release --locked
```

```bash
cargo test --release --locked
```

```bash
cargo clippy --release --locked
```

Changes that affect booting, networking, disks or the guest can't be covered by unit tests. For those, GitHub also runs the tests that boot real VMs, on Windows and Linux (`vm-tests.yml`). Describe what you ran on a real box (for example: created from a kit, booted, Docker inside, network, workspace, stop and restart) in the pull request.

## Guidelines

- **Keep it independent.** Never copy code, binaries, configuration or text from Docker Sandboxes or other proprietary software. Interoperability with sbx is through its public behaviour only.
- **Upstream names stay upstream.** `nerdbox` refers to containerd/nerdbox (annotations, services, the shim name it defines). Elpis's own things are named `elpis`.
- **Ported code keeps its attribution.** Code ported from an Apache-2.0 project (containerd/nerdbox, libkrun) says so in a comment and is listed in [NOTICE](NOTICE).
- **libkrun changes are patches** in `patches/libkrun/`, numbered, each with a description of the problem it fixes, and applied by `scripts/fetch-libkrun.sh`. Keep them small and upstreamable.
- **No new dependencies without need.** Explain any you add; prefer well-maintained crates with permissive licenses compatible with Apache-2.0.
- **Errors carry context** (`anyhow::Context`), and user-facing messages say what to do next.
- **Docs move with code.** Update the README or `docs/` when you change a command, option, file or default.
- Keep commits focused, with a message that explains why.

## Releases

`.github/workflows/release.yml` builds the downloads. To make a release:

1. Set the version in `Cargo.toml` (`[workspace.package]`), build so that `Cargo.lock` follows, and merge that.
2. Run the **Release** workflow from the Actions tab on `main`. It builds and tests the packages without releasing anything. It also runs a box from each. Run one from its Windows package on a PC of your own too: GitHub's runners have Windows Server.
3. Push the tag `vX.Y.Z`. The workflow builds again and makes a **draft** release with the packages, the guest's sources, `SHA256SUMS` and a build attestation.
4. Try the draft's packages, then publish it. Never publish one without its `guest-sources` file: the licences of the guest's programs require it.

`scripts/package.py` makes the same packages from a local build. It stops at a crate whose licence it doesn't know how to meet; think about that licence before adding it to the list there.

The programs aren't signed. Signing them for Windows goes between the build and the package in `release.yml`.

## Documentation and the wiki

`docs/*.md` is the only source for the documentation. The [GitHub Wiki](https://github.com/NicholasSparks01/elpis/wiki) is generated from it by `scripts/make-wiki.py`, which `.github/workflows/wiki.yml` runs when a change to `docs/` reaches `main`. Make edits in `docs/`: changes made to those pages in the wiki are overwritten.

A new document also goes in `PAGES` in that script. CI checks that, and that every link and anchor resolves. To run the same check:

```bash
python scripts/make-wiki.py --check
```

To see the wiki pages before they are published:

```bash
python scripts/make-wiki.py target/wiki
```

## License

By contributing you agree that your contributions are licensed under the [Apache License 2.0](LICENSE), the project's license.
