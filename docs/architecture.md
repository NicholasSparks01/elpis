# Architecture

Elpis runs each sandbox ("box") as one OCI container inside its own microVM. It replaces two things a container platform normally provides: **containerd** (the engine plays its role toward the shim) and the **VM backend** (the shim embeds libkrun, on Windows Hypervisor Platform or KVM).

```
┌──────────────── Windows host ──────────────────────────────────────────┐
│ elpis (command line and dashboard)                                     │
│   └ elpis (engine library)                                             │
│       ├ workdir, kits, registry, boxfile   boxes, images, setup        │
│       ├ session                            shim lifecycle, Task client │
│       ├ netstack + policy + credproxy      the box's network           │
│       └ events, shimlog, stdio             what containerd would serve │
│           │ ttrpc on a named pipe (containerd.task.v3.Task)            │
│ elpis-shim (one process per box)                                       │
│   ├ setup: OCI bundle + mounts → disks, shares, NIC, guest bundle      │
│   ├ ttrpc forwarder to vminitd, stdio streams, events, clock resync    │
│   └ libkrun (linked in) ── WHP or KVM                                  │
╞════════════════════════ VM boundary ═══════════════════════════════════╡
│ Linux 6.12 guest kernel                                                │
│ VM rootfs (erofs, read-only): vminitd + crun                           │
│   └ the container: overlay(erofs image layers, ext4 writable layer)    │
└────────────────────────────────────────────────────────────────────────┘
```

## Components

| Crate / folder | Role |
|---|---|
| `crates/elpis` | The engine library. Everything the front ends do goes through it. |
| `crates/elpis-cli` | The `elpis` program: the CLI, and the terminal dashboard (ratatui, `tui.rs`) it opens when given no command |
| `crates/elpis-shim` | The containerd shim v2 with libkrun embedded |
| `guest/` | Dockerfile for the guest kernel and VM rootfs, plus Elpis's vminitd plugin and the tools-VM init |
| `patches/libkrun/` | Patches applied to the pinned libkrun by `scripts/fetch-libkrun.sh` |

## Lifecycle of a box start

1. **Prepare.** The engine loads the box folder: `bundle\config.json` (the OCI spec), `rootfs.json` (the mounts), `box.json` (kit, workspace, ports). It merges in the workspace share, Docker disk, credential-proxy environment and network annotations.
2. **Event socket.** It serves containerd's event service on a Windows AF_UNIX socket and passes it to the shim as `TTRPC_ADDRESS`.
3. **Shared folders.** On Windows it opens a pipe where the shim asks for the files of the shared folders ([how](vmm.md#shared-folders-on-windows)).
4. **Launch.** It runs `elpis-shim start`, which re-executes itself as the long-lived shim and prints its named-pipe address. The engine connects with ttrpc and reads the shim's JSON log pipe.
5. **Create.** On `Task.Create` the shim turns the request into VM devices:
   - the ext4 writable layer and each erofs image layer become virtio-blk disks (many layers are combined into one GPT disk through a VMDK descriptor, without copying)
   - bind mounts become virtio-fs shares
   - the network annotations become a virtio-net NIC on the engine's `net.sock`
   - stdio pipes become vsock streams
   
   It boots the VM (direct ELF kernel boot, ACPI, virtio-mmio), waits for vminitd to dial vsock port 1025, sets up the guest bundle and mounts, and forwards `Create`.
6. **Start and setup.** The engine calls `Start`, then runs the kit's setup through `Exec`: CA install, files, install steps (first boot), startup steps, and `dockerd` when the box has Docker.
7. **Run.** Task calls are forwarded to vminitd. Exec stdio flows over vsock streams. Guest events (`TaskExit`, `TaskExecStarted`, …) are republished to the engine, which uses them to count terminals for auto-stop. The shim resyncs the guest clock at boot, on resume from sleep and on host clock jumps.
8. **Stop.** `Kill`, `Delete`, `Shutdown`; the guest powers off and the shim process exits.

## Runtime backends

The engine runs a box through two traits in `backend.rs`: `RuntimeBackend` (start a box from its prepared folder) and `RunningBox` (what you can do with a box that is up: its control address, network, terminals and commands, events, state, exit, stop). The front ends start boxes with `elpis::backend::start` and hold a `Box<dyn RunningBox>`, so a new way of running a box (a remote one, say) needs those two traits and no front-end changes.

Two backends exist today, both containerd shims driven over ttrpc by `Session`: **libkrun** (`elpis-shim.exe`) and **docker-sandbox** (an installed Docker Sandboxes shim). The shim you choose (`--shim`, `ELPIS_SHIM`) picks the backend.

The traits stop where a box stops being the same everywhere. Making and deleting a box's folder (`workdir`) is common to every backend and needs no VM, so it isn't in them, and `exec` is not a method of its own: a running box hands out `Execs`, which also serves terminals and the commands other processes run with `elpis attach`.

## Host operating systems

Boxes run on Windows (x64, Windows Hypervisor Platform) and on Linux (x86_64, KVM). Linux support is new. The rest of this documentation is written for Windows, with what differs on Linux named where it matters and in the table below.

What differs between hosts is in `crates/elpis/src/sys/`: `windows/`, `unix/` for what every Unix has, and `linux.rs` for what only Linux has. What only the VM's process needs is in `crates/elpis-shim/src/host/`. Nothing else asks which OS it runs on, and a test enforces that.

| | Windows | Linux |
|---|---|---|
| Hypervisor | WHP | KVM; you need read and write access to `/dev/kvm` |
| Data folder (without `ELPIS_HOME`) | `%USERPROFILE%\elpis` | `$XDG_DATA_HOME/elpis`, else `~/.local/share/elpis`, made for the user alone |
| Pipes to the shim | Named pipes | Unix sockets in `$XDG_RUNTIME_DIR/elpis`, else `/tmp/elpis-UID`, which must be the user's own with mode 0700; each box has its own folder there |
| Files in shared folders | Opened by the engine, which hands them to the shim | Opened by the shim, confined to them |
| A box's sockets | In the box's folder (the shim's in `bundle\vm`) | In a folder there named after a hash of the box's path, which can be too long for a socket |
| The shim ends with its owner | A kill-on-close job object | A pipe: the engine holds the writing end, and the shim exits when it closes |
| What the shim may touch | Its own box's files: the process with the VM is started in an AppContainer ([`appcontainer.rs`](../crates/elpis/src/sys/windows/appcontainer.rs)) | Its own box's files and sockets: it gives up the rest before it starts the VM ([`confine.rs`](../crates/elpis-shim/src/confine.rs), Landlock and seccomp), and a helper process makes its connections |
| One VM per disk | The disk is opened without sharing | A file lock the shim holds on every disk the box can write to |
| A workspace's path in the box | `C:\code\app` → `/c/code/app` | The same path. `/`, `/home`, `/usr` and the like, and anything in `/dev`, `/etc`, `/proc`, `/run` or `/sys`, can't be shared, since that would hide the box's own |
| Stored keys | Credential Manager | The desktop's keyring, over D-Bus (Secret Service); with `ELPIS_SECRETS=file`, a file only you can read |
| Sign-ins | Files encrypted with DPAPI | Files encrypted with AES-256-GCM, whose key is kept where the stored keys are |
| Terminals from the dashboard | Windows Terminal | A tmux window when the dashboard runs in tmux, else the desktop's terminal (`xdg-terminal-exec`, `x-terminal-emulator`), else the command to run yourself |

## Box states

A box's configuration is on disk; what is happening to it is recorded by whoever runs it in `state\lifecycle.json` (the state, when it began, the owning process and when that started and, for a failure, why). `elpis::lifecycle::observe` combines the two and checks whether the owner is still alive (the same process, not a later one that was given its id; changing the clock makes no difference).

| State | Meaning |
|---|---|
| `created` | Configuration exists, but disks or layers are missing (creation was interrupted) |
| `prepared` | Images and disks are ready; not started |
| `starting` | VM initialization is underway |
| `running` | The guest is operational |
| `stopping` | Shutdown is underway |
| `stopped` | Cleanly stopped |
| `failed` | The last start or run failed; the record says why |
| `recovery` | It was starting, running or stopping and the process that owned it is gone (a crash, a killed terminal, a power cut) |

```
created → prepared → starting → running → stopping → stopped
                        │          │          │          ↑ (start again)
                        └──────────┴──────────┴──→ failed
         live state, owner gone → recovery → stopped
```

Starting a box claims it: a box another process is running is refused (two VMs must never share a box folder), a box in `recovery` whose VM still has the disk open is refused too, and any other box in `recovery` is cleaned up first (stale `running.json`, `events.sock`, `net.sock`, `approvals.json` and published-port sockets; its disks are never touched, and the writable layer's ext4 journal replays at the next boot). Every transition is an event.

## Events

Besides the text log, each running box reports structured events: `elpis::eventbus::EventBus` hands them to in-process subscribers (`RunningBox::events().subscribe()`) and appends each as a line of JSON to `state\events.jsonl`, which `elpis events` and any other program can read. Each event has `seq`, `at_ms` (Unix milliseconds), `box_id` (the box's name) and a `type`:

| `type` | Fields | When |
|---|---|---|
| `box_created` | `source` | The box was made |
| `state_changed` | `from`, `to`, `reason` | A lifecycle transition ([Box states](#box-states)) |
| `vm_started` | `boot_ms` | The VM booted and the container exists |
| `agent_started` | | The container's init process is running |
| `network_allowed`, `network_blocked`, `network_asked` | `destination` (`host`, `rule`) | The policy let a connection through, refused it, or is holding it for an answer |
| `credential_used` | `service`, `host` | The credential proxy added a stored key or sign-in to a connection (never the key or token itself) |
| `box_exited` | `status` | The container's init process exited |

Subscribers can't stall a box: one that falls behind loses events (and can see how many), and the file rotates at 4 MB to `events.jsonl.1`. Events name destinations, services and states; they never carry keys, request contents or file contents.

## Data paths

| Path | Transport |
|---|---|
| Control | engine ⇄ shim: ttrpc on a named pipe; shim ⇄ vminitd: ttrpc on vsock 1025 |
| Stdio | Windows named pipes ⇄ shim ⇄ vsock 1026 streams |
| Network | virtio-net ⇄ `net.sock` ⇄ engine's smoltcp stack ⇄ Windows sockets ([Networking](networking.md)) |
| Files | virtio-fs for shared folders; virtio-blk for layers and disks |
| Host ports | published: Windows listener → stack → guest; `--host-port`: guest socket → vsock stream → shim → host socket |

## Images and disks

`registry.rs` pulls images anonymously from OCI registries. Each layer tar is converted to an erofs image, cached by digest under `images\layers`, and shared by every box that uses it. Each layer is made by one pull at a time (a `.lock` file beside it, held open while it is made); another pull that needs it waits and then uses the result. Conversion and ext4 formatting run in a **tools VM**: the shim boots the same kernel into `elpis-mkfs` for half a second per job. A box's own state is its sparse ext4 `rwlayer.img`; templates freeze that layer into a read-only one.

## Compatibility with Docker Sandboxes

The shim speaks the same command line, Task API and log format as Docker Sandboxes' `containerd-shim-nerdbox-v1.exe`, so the engine can also drive an installed copy of sbx (`--shim sbx`). That path is optional and uses your installed software under its own terms. With the guest built, nothing from sbx is used.

## Upstream

- **[containerd/nerdbox](https://github.com/containerd/nerdbox)** (Apache-2.0): the guest protocol, `vminitd`, the kernel config and patches. The shim's setup, GPT and stream code are ports of its Go shim. The `io.containerd.nerdbox.*` annotations and `nerdbox.services.*` APIs keep their upstream names.
- **[libkrun](https://github.com/containers/libkrun)** (Apache-2.0): the VMM, pinned and patched ([VMM](vmm.md)).
- **smoltcp, rustls, rcgen, ratatui** and the rest of `Cargo.lock`.

See [NOTICE](../NOTICE).
