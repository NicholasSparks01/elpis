# Getting started

This guide takes you from a download, or a fresh clone, to an agent running in its own microVM.

## 1. Check the prerequisites

- **Windows 10/11 x64** with **Windows Hypervisor Platform** enabled: *Turn Windows features on or off* → **Windows Hypervisor Platform**, then restart. It coexists with Hyper-V and WSL2. Windows Terminal is optional; terminals open in it when it's there.
- **Linux on x86_64** with read and write access to `/dev/kvm`, and glibc 2.35 or newer for the download (Ubuntu 22.04, Debian 12 and later). A desktop keyring (GNOME Keyring or KWallet) holds your API keys; without one, see [Credentials](credentials.md#without-a-keyring-linux). The programs have no `.exe` there.

Virtualization must be enabled in firmware. You don't need Rust, Docker or Docker Sandboxes.

## 2. Install

Download the package for your system from the [releases page](https://github.com/NicholasSparks01/elpis/releases) and unpack it. If there is no release there yet, [build Elpis yourself](#build-it-yourself).

| System | Download | For example |
|---|---|---|
| Windows | `elpis-VERSION-windows-x86_64.zip` | *Extract All…* to `%LOCALAPPDATA%\Programs` |
| Linux | `elpis-VERSION-linux-x86_64.tar.gz` | `mkdir -p ~/.local/opt && tar -xf elpis-*-linux-x86_64.tar.gz -C ~/.local/opt` |

Keep the files of the folder together: `elpis` looks for `elpis-shim` and the guest (`elpis-kernel-x86_64`, `elpis-rootfs-x86_64.erofs`) beside itself. Put it in a folder of your own rather than in `Program Files`. Then, in that folder:

```bash
elpis doctor
```

(`.\elpis doctor` in PowerShell, `./elpis doctor` on Linux.) It [checks](cli.md#doctor) whether boxes can run on this computer, and says what to do if they can't. Add the folder to your `PATH` to type just `elpis` from anywhere, as the rest of the documentation does.

The programs aren't signed yet, so Windows SmartScreen may warn about them. To check that a download was built by this project's release workflow, with the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify elpis-VERSION-windows-x86_64.zip --repo NicholasSparks01/elpis
```

`SHA256SUMS` on the same page has every file's checksum. The `guest-sources` file there has the source code of the guest's GPL programs; you don't need it to run Elpis.

To upgrade, stop your boxes and replace the folder with the new one. Boxes, images and keys are kept elsewhere ([below](#where-things-live)).

## 3. Run an agent

```bash
elpis kits
```

lists the agents you can run. Then pick one and a project folder:

```bash
elpis run opencode C:\code\myproject
```

The first run pulls the kit and its image, converts the image layers for the VM (cached afterwards), creates the box `opencode-myproject`, boots it, runs the kit's setup, and opens the agent in your terminal. Your folder appears inside the box at `/c/code/myproject`. Leave the agent and the box stops; run the same command again to come back to it.

To give the agent an API key without putting the key in the box:

```bash
elpis secret set anthropic
```

The next `run` asks whether the box may use it. With a subscription instead of a key, say yes when `run` asks to keep the sign-in on this computer, then sign in inside the agent. See [Credentials](credentials.md).

## 4. Try the dashboard

```bash
elpis
```

With no command, `elpis` opens the dashboard (TUI). It shows every box with its CPU, RAM and network activity, and lets you start, stop, open terminals, edit network rules and create boxes from agents or templates. See [Usage](usage.md#the-tui).

## Build it yourself

Besides the [above](#1-check-the-prerequisites), this takes:

| Need | Why | How to check |
|---|---|---|
| Rust stable (on Windows the MSVC toolchain) | Builds every crate | `rustup show` lists `x86_64-pc-windows-msvc` |
| Git, and on Windows a POSIX shell (Git Bash) | Runs the `scripts/*.sh` | `bash --version` |
| Docker with buildx (on Windows Docker Desktop) | Builds the guest kernel and rootfs **once** | `docker buildx version` |

### The programs

From the repository root, in Git Bash:

```bash
./scripts/fetch-libkrun.sh
```

```bash
cargo build --release
```

`fetch-libkrun.sh` clones libkrun at a pinned commit into `third_party/libkrun` and applies the patches in `patches/libkrun/`. Run it again after pulling a change to the pin or the patches; it is safe to repeat.

The binaries land in `target\release\`: `elpis.exe`, the program you run, and `elpis-shim.exe`, which holds each box's VM.

### The guest

```bash
./scripts/build-guest.sh --install
```

This builds the Linux kernel and the VM root filesystem in Docker (the kernel takes a few minutes the first time, then it's cached) and copies `elpis-kernel-x86_64` and `elpis-rootfs-x86_64.erofs` next to `elpis-shim.exe`. Docker is needed only for this step.

Once the guest is installed, Elpis is self-contained: `elpis-shim` is the default shim and disks are formatted in short-lived tools VMs. See [guest/README.md](../guest/README.md) for what is inside.

`target/release/elpis.exe doctor` then says whether boxes can run.

### A package

`python scripts/package.py` makes the same package as a release does from what you built, in `target/package`. Anyone you give it to must also get the guest's sources (`./scripts/build-guest.sh --sources`, then `python scripts/package.py --sources`), which its GPL programs require.

## Where things live

Everything Elpis creates is in `%USERPROFILE%\elpis` (on Linux `~/.local/share/elpis`; or `ELPIS_HOME`): one folder per box, plus `images\`, `kits\`, `templates\` and `proxy\`. Deleting a box with `elpis rm NAME` removes its folder. See [Configuration](configuration.md#the-data-folder).

## Next

- [Usage](usage.md) for exec, published ports, templates and Docker inside the box
- [Networking and policy](networking.md) to restrict what a box can reach
- [Troubleshooting](troubleshooting.md) if something doesn't start
