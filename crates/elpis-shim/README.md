# elpis-shim

A containerd shim (v2, ttrpc) that runs an elpis box in a microVM on **libkrun**, over Windows Hypervisor Platform or KVM. It needs no `sailor.dll` and no Go.

It is a drop-in for sbx's `containerd-shim-nerdbox-v1.exe` + `sailor.dll`:
- same command line (`-namespace -id -address -publish-binary start|delete`)
- the same `containerd.task.v3.Task` API on a named pipe
- the same JSON log pipe

So the engine, CLI and TUI drive it unchanged.

```bash
elpis boot --work C:\Users\me\elpis\mybox --net --shim krun
```

```powershell
$env:ELPIS_SHIM = 'krun'   # elpis then uses it, for commands and the dashboard
```

`elpis-shim.exe` must sit beside `elpis.exe` (on Linux both without the `.exe`). What depends on the host's OS is in `src/host/`.

## Building

libkrun 2.0 is pinned and [patched](#libkrun-patches):

```bash
./scripts/fetch-libkrun.sh
```

```bash
cargo build --release -p elpis-shim
```

The script clones libkrun into `third_party/libkrun` at the pinned revision and applies `patches/libkrun/*.patch`. `.cargo/config.toml` points libkrun's build at a stub for its own guest init, which elpis doesn't use.

## What it does

On **Create**, the shim does the work containerd/nerdbox's Go shim does. That code is ported in `setup.rs`, `gpt.rs` and `streams.rs`:

| Host side (the request and `bundle\config.json`) | Becomes |
|---|---|
| Rootfs: ext4 writable layer | a virtio-blk disk, writable (read-only if the mount says `ro`, as a template layer does) |
| Rootfs: erofs layers | a disk each; more than 8 go into **one GPT disk**: `merged_fs_gpt.vmdk` with FLAT extents over the layer files, nothing copied |
| `ext4` spec mounts (`docker.img`, kit volumes) | a disk each, mounted by vminitd at `/run/mnt/sdX` and bind-mounted into the container |
| `bind` mounts and sbx's `policybinds` | a virtio-fs share each (`bind-<hash>`), mounted at `/run/mnt/<tag>` |
| `io.containerd.nerdbox.network.*` | a virtio-net NIC on the engine's `net.sock`, plus `-network=mac=…` for vminitd |
| `io.containerd.nerdbox.ctr.network.*` | `nw-config.json` in the guest bundle |
| `io.containerd.nerdbox.ctr.dns` | `resolv.conf` in the guest bundle, bind-mounted at `/etc/resolv.conf` |
| `io.containerd.nerdbox.resources.cpu/.memory` | vCPUs and RAM |
| `uds` mounts (the engine's `--host-port` sockets) | containerd/nerdbox **socket forwarding**: vminitd listens at `/run/socketfwd/<id>.sock`, bind-mounted into the container; the shim dials the host socket for each connection and relays it over a vsock stream |
| stdio named pipes (`\\.\pipe\…`) | vsock streams (`stream://ID` on port 1026), copied to and from the pipes |

`start` runs the process with the VM, `serve`, confined to its own box's files ([`confine.rs`](src/confine.rs)). On Windows it starts it in the AppContainer that `ELPIS_CONTAINER` names; without that variable, or where Windows can't, it isn't confined, and `shim.log` says so ([how](../../docs/vmm.md#confinement-on-windows)). On Linux `serve` confines itself before it starts any thread, and leaves a helper process behind that makes its connections ([how](../../docs/vmm.md#confinement-on-linux)); `BOOT_TEST_OPEN` and `BOOT_TEST_CONNECT` with `boot-test` show what it can still open and connect to. `start` and `mkfs` keep the files they were given open from the process that runs the VM, which would otherwise get them too: on Windows every inheritable handle, such as the file `elpis`'s output is redirected to, and on Linux every descriptor without close-on-exec (`keep_handles_to_ourselves`).

Then the shim:
1. boots the VM (`vm.rs`): kernel with direct ELF boot, the VM rootfs as `/dev/vda`, ACPI, virtio-mmio
2. accepts vminitd's ttrpc connection on vsock 1025
3. calls `Bundle.Create` and `Mount.MountAll`
4. forwards `Task.Create` with guest device paths

Once vminitd is up, the shim also subscribes to its event stream (`nerdbox.services.vmevents.v1.Events/Stream`, a server-streaming ttrpc call). It republishes each event, in order, to containerd's event service at `TTRPC_ADDRESS` (`Events/Forward`), with its own namespace and timestamp, as the Go shim does. These are TaskCreate, TaskStart, TaskExecAdded, TaskExecStarted, TaskExit and so on. The engine logs them and counts terminal sessions from them, which is what auto-stop uses.

The guest also gets a **virtio-rtc** device: the host's clocks, which vminitd sees as a PTP clock. The shim calls vminitd's `Clock/Resync` in three cases:
- at boot
- whenever Windows resumes from sleep (`PowerRegisterSuspendResumeNotification`); on Linux the next case covers it
- whenever the host clock jumps (the wall clock and the monotonic counter disagree)

`ELPIS_CLOCK_RESYNC_SECS` adds a periodic resync. The guest clock stays right across host sleep, as sbx's does.

Every other Task call is **forwarded to vminitd**, which serves `containerd.task.v3.Task` itself, with three exceptions:
- **Exec** gets its stdio turned into streams.
- **Connect** reports this process's pid.
- **Shutdown** unmounts the VM-level mounts, then ends the process, and the VM with it.

There is one shim process per VM: libkrun ends its process when the guest powers off.

## Files

Under `<box>\bundle\vm\`:

| File | What it is |
|---|---|
| `shim.log` | The shim's own log (also sent to the engine's log pipe) |
| `krun.log` | libkrun's log (warnings by default; `ELPIS_KRUN_LOG=debug`) and the guest's console (`init_or_kernel` lines: kernel boot, vminitd's JSON log) |
| `run_vminitd.sock`, `streaming.sock` | vsock 1025 and 1026, bridged to AF_UNIX (on Linux in the [runtime folder](../../docs/architecture.md#host-operating-systems) instead) |
| `merged_fs_gpt.vmdk`, `merged_fs_gpt_header.bin` | The GPT disk of an image with more than 8 layers |

## Environment

| Variable | Meaning |
|---|---|
| `ELPIS_KERNEL`, `ELPIS_ROOTFS` | Guest kernel and VM rootfs. Default: beside `elpis-shim.exe` ([`guest/`](../../guest), `scripts/build-guest.sh --install`), else Docker Sandboxes' `libexec` |
| `ELPIS_KRUN_LOG` | `debug` or `info` for libkrun's log |
| `ELPIS_SHIM_DEBUG` | Log every forwarded call |
| `ELPIS_KERNEL_ARGS` | Extra kernel arguments |
| `ELPIS_VIRTIO=pci` | virtio-pci (legacy INTx) instead of virtio-mmio. Both pass the full test. |
| `ELPIS_CLOCK_RESYNC_SECS` | Also resync the guest clock on this period |

**Tools VM:** `elpis-shim mkfs erofs LAYER.tar OUT.erofs` and `elpis-shim mkfs ext4 DISK.img LABEL` make filesystems in a short-lived VM booted into the guest's `elpis-mkfs`. The engine uses this instead of sbx's `mkfs.*.exe` when the guest is installed (`ELPIS_MKFS=vm|sbx` to choose). Each run takes about half a second plus the tool's own time.

**Check:** `elpis-shim check FOLDER` prints, as JSON, its version, whether the hypervisor can be used, the guest files it found, and whether a process that it starts as it starts a VM's is confined. FOLDER is an empty one that stands for a box's. [`elpis doctor`](../../docs/cli.md#doctor) runs it.

`elpis-shim -id x boot-test`, run in a box's `bundle` folder, prepares and boots exactly as Create would and reports whether vminitd connects. Switches for bisecting are documented on `boot_test`.

## Verified

Tested on Windows, on a box made from the opencode kit, with Docker inside, a shared workspace and `--net`.

| Check | Result |
|---|---|
| Boot to vminitd | ≈450 ms |
| Create | ≈600 ms |
| Kit setup steps, Docker ready, `docker run hello-world` | ✅ |
| DNS and HTTPS through the engine's netstack and policy | ✅ |
| Workspace read and written by the agent user; Windows edits seen live | ✅ |
| Writable layer persists across restarts | ✅ |
| `exec` joining from a second process | ✅ |
| Exit codes (including 127) | ✅ |
| Interactive TTY with window size | ✅ |
| Task events reach the engine (same sequence as with Sailor) | ✅ |
| `--host-port`: the agent user reaches a Windows `127.0.0.1` server through a forwarded socket, repeatedly | ✅ |
| Guest clock set back to 2020, then resynced from virtio-rtc to within 1 s of the host | ✅ |
| virtio-pci: boot, Docker, network, workspace, host port; 395 MB/s fsynced writes, same as MMIO | ✅ |
| The owner process counts a terminal opened by another process (opened, then closed) | ✅ |
| Clean stop | ✅ |

## Not done yet

- **Without elpis's guest installed**, sbx's kernel and rootfs are booted instead, and sbx's `mkfs.*.exe` make the disks.
- **Resync on sleep is untested here:** this machine was never put to sleep. The resync call itself is verified.

## libkrun patches

[`patches/libkrun/`](../../patches/libkrun), applied by `scripts/fetch-libkrun.sh`, on libkrun main `abe0a0f`:

| Patch | What it fixes |
|---|---|
| `0001-windows-external-kernel` | Boot an external ELF kernel on Windows (a small `PT_LOAD` loader, entered at `e_entry` through the 64-bit boot protocol); upstream only booted libkrunfw or UEFI there |
| `0002-windows-virtio-rtc` | virtio-rtc on Windows. Clocks come from the system time and QPC; the alarm uses an EventFd and a timer thread instead of `timerfd`. The legacy CMOS RTC stays. |
| `0003-whp-forward-apic-eoi` | Forward WHP `ApicEoi` exits to the userspace IOAPIC. They were dropped, so Remote-IRR never cleared and virtio-pci (level-triggered INTx) stalled after its first interrupts. |
| `0006-windows-virtiofs-guest-names` | Reject virtio-fs file and xattr names containing `/`, `\`, `:` or control characters, `.`/`..`, or a Windows path prefix, before they reach the host. `Path::join` let such names replace the share root (a host path escape) or open alternate data streams. |
| `0007-windows-virtiofs-rename-paths` | Update the host paths virtio-fs keeps for its inodes when a file or directory is renamed. They were left stale for up to 5 s, so using what had just been renamed failed or, if the old name had been reused, could reach the wrong file. |
| `0008-windows-virtiofs-unlink-paths` | Switch the host path virtio-fs keeps for a file to another of its hard links, inside the share, when the recorded one is removed. It was left stale for up to 5 s, so using the file through its other names failed or, if the removed name had been reused, could reach the wrong file. |
| `0009-windows-virtiofs-replaced-links` | Do the same as `0008` when a rename replaces one of a file's hard links. For up to 5 s, linking that file through its other names linked the one that had replaced it. |
| `0010-virtiofs-guest-names` | On every host, refuse guest file names that aren't a single directory entry. On Linux, `../x` or `/etc/passwd` from a hostile guest kernel reached files outside the share. |
| `0011-linux-virtiofs-simplified-permissions` | Support the `LinuxSimplified` share permissions on Linux hosts without root, and never store setuid or setgid bits or device nodes. |
