# The VMM: what it must do for the elpis guest

The VMM turns a kernel, some disk files and some sockets into a running Linux VM. In this project it is [libkrun](https://github.com/containers/libkrun), over Windows Hypervisor Platform (WHP) or KVM on Linux, driven by [`elpis-shim`](../crates/elpis-shim). This document defines the VMM's job in terms of open interfaces: containerd/nerdbox's `pkg/vm` contract, and what the guest (`vminitd`) expects to find.

## 1. Where it sits

```
engine (crates/elpis)
  │ ttrpc over a named pipe (on Linux a Unix socket): containerd.task.v3.Task
elpis-shim (Rust)            ── prepares disks, shares, NIC; forwards Task calls to vminitd
  │ libkrun API (in-process)
libkrun                        ── the VMM
  │ WHv* (WinHvPlatform.dll), or ioctls on /dev/kvm
Windows Hypervisor Platform, or KVM
  ═══════════════ VM boundary ═══════════════
guest kernel                   ── Linux + containerd/nerdbox's patches (guest/)
VM rootfs (erofs)              ── vminitd + crun (guest/)
  └ the container: an overlay of erofs layers + an ext4 writable layer
```

## 2. The contract

containerd/nerdbox defines what a VM backend must provide (`pkg/vm`, Apache-2.0):

```go
type Instance interface {
    SetCPUAndMemory(ctx context.Context, cpu uint8, ram uint32) error
    AddFS(ctx context.Context, tag, mountPath string, opts ...MountOpt) error
    AddDisk(ctx context.Context, blockID, mountPath string, opts ...MountOpt) error
    AddNIC(ctx context.Context, endpoint string, mac net.HardwareAddr, mode NetworkMode, opts ...NetworkOpt) error
    Start(ctx context.Context, opts ...StartOpt) error
    Client() *ttrpc.Client
    Shutdown(context.Context) error
    StartStream(ctx context.Context, streamID string, opts ...StreamOpt) (net.Conn, error)
}
```

elpis-shim implements the same contract in Rust, on libkrun 2.0's builder API:

| `pkg/vm` | elpis-shim on libkrun 2.0 |
|---|---|
| `SetCPUAndMemory` | `VmmBuilder::vcpus`, `ram_mib` |
| kernel and root | `Payload::load_external` (ELF), the VM rootfs as the first `BlockDevice` |
| `AddDisk` (raw or VMDK, read-only) | `BlockDevice::new(.., DiskFormat::Raw / Vmdk)`, `set_read_only` |
| `AddFS` (tag, read-only) | `FsDevice::new` / `new_read_only` |
| `AddNIC` (unix socket, MAC) | `NetDevice::new_unixstream_path` |
| vsock 1025 (connect) / 1026 (listen) | `VsockDevice::add_unix_port` |
| `Start` | `Vmm::run` (on its own thread; ends the process when the guest powers off) |
| `Client` / `StartStream` | the shim's ttrpc client and stream handshake over the vsock sockets |

## 3. What the guest needs

### Boot
- **Direct kernel boot** of an ELF `vmlinux` with no firmware and no initrd. The VM rootfs (erofs) is `/dev/vda`, mounted read-only as `/`.
- **ACPI tables.** On WHP the guest stalls early in boot without them, even with virtio-mmio.
- **Kernel command line:** `console=hvc0 root=/dev/vda rootfstype=erofs ro init=/sbin/vminitd -- -vsock-rpc-port=1025 -vsock-stream-port=1026 -vsock-cid=3`, plus `-network=mac=…` for each NIC.

### Devices

| Device | What the guest uses it for |
|---|---|
| virtio-blk ×N | rootfs (`vda`), the writable layer, image layers (one disk each, or one GPT disk of all layers via a VMDK descriptor), `docker.img` and volumes |
| virtio-fs | host folders shared into the container (`bind-<hash>` tags, mounted by vminitd) |
| virtio-net | the box's network: a unix stream socket carrying `[u32 big-endian length][Ethernet frame]` to the engine's netstack |
| virtio-vsock | vminitd's ttrpc control channel (port 1025, guest dials) and data streams (port 1026, host dials, containerd/nerdbox's `StartStream` handshake) |
| virtio-console | `hvc0` |
| virtio-rng, virtio-balloon (free page reporting), virtio-rtc | entropy, returning memory to the host, clock source |

### Shared folders on Windows

The VM's process handles everything a guest sends, so it has as few rights as possible ([below](#confinement-on-windows)). On Windows, letting it open the files of a shared folder would take changing the permissions of your files. So the shim doesn't open them: the engine does, and duplicates the open handles into the shim's process. Reading, writing, listing and deleting then go straight to the file as before; only opening, creating, renaming and linking ask the engine, which adds about 0.02 ms to each. A box makes a few such requests for every file it opens, so work on many small files is the part that gets slower.

- libkrun calls a trait, `ShareFiles`, for everything that takes a name or a file ID (patch 0014). The shim gives it one that asks over a named pipe, a connection for each share (`sys/windows/share_files.rs`).
- The engine answers with libkrun's own code for it, after checking each request as if a hostile guest had sent it: plain names inside the share only, only file IDs that this share gave out, nothing that changes a read-only share, and no folder with the right to change it, since that would be enough to turn it into a junction to anywhere.
- It answers only the process it started, and reads which folders are shared from the box's spec itself, before the shim starts.
- A shim that wasn't told of a pipe (`ELPIS_SHARE_PIPE`), because sbx or you started it, opens the files itself.

On Linux the shim opens them itself: it is confined to the box's files.

### Confinement on Windows

A process can't give up its rights on Windows as it can on Linux, so the VM's process is started without them, in an AppContainer (`sys/windows/appcontainer.rs`). `elpis-shim start` does that for a box and `elpis-shim mkfs` for the tools VM; both keep your rights, and deal with no guest but for reading the line in which the tools VM says how it went.

- The engine names the container (`ELPIS_CONTAINER`), one for each box. It is registered with Windows when the box starts and forgotten when it stops; while it is, `%LOCALAPPDATA%\Packages` has a folder `elpis.…` for it. A shim that isn't told of one, because sbx or you started it, runs unconfined and says so in `shim.log`.
- `confine.rs` lists the files it needs. Each gets an entry in its permissions, for a *capability* made from its path and the kind of access, and the process is started with those capabilities. So an image's layer has one entry, not one for each box that uses it, and another box's process, without the capability, can't open it. The permissions of your shared folders aren't changed.
- It is given one capability of Windows' own, `hypervisorPlatform`, without which Windows refuses it a VM. The shim tries that first; if it is refused, `start` starts it again unconfined.
- It can't start programs, make code at run time or load libraries from folders it can write, and the engine's job object keeps it from the clipboard.
- `bundle\vm` is the one folder it can write, so that is removed and made anew before each start. A process that had been taken over could have left a junction there, for the next start to follow.
- It can make named pipes only in a folder of its own. The shim's reply to `start` therefore says where its log is, as `log`, next to the address. The pipes the engine makes for it let in the container as well as you.

### Confinement on Linux

The VM's process gives up its rights itself, before it starts a thread (`host/linux.rs` in the shim), to all but what `confine.rs` lists.

- **Landlock** takes away files, and what else this kernel's version of it covers.
- **A filter for system calls** (seccomp, `host/linux/sockets.rs`) takes away what Landlock doesn't: every kind of socket but local stream sockets, `io_uring` (whose requests no filter sees), and the ways programs share data that aren't files.
- **A helper connects its sockets.** A filter sees the numbers in a call and not what they point to, so it can't tell one address from another. So the process forks first. The child runs the VM; its parent, as confined as the child is but for the filter, gets each of its `connect` calls from the kernel, reads the address, and if it is one of the box's own, connects the socket itself. It doesn't let the child's own call go on, because the child could change the address after it was checked. That adds a fraction of a millisecond to a connection.
- The helper ends when the VM's process does, with its exit code, and the VM's process when the helper does. So there are two `elpis-shim` processes for each box. The pid in the reply to `start` is the helper's; the one in `shim.log` is the VM's process.
- From Linux 7.1 on, Landlock can refuse connections by path too, and does so as well.
- Each box has a folder for its pipes in the [runtime folder](architecture.md#host-operating-systems), so that it can be let in to its own and not to another's.

The tools VM has no sockets, and so no helper.

### Transport
virtio-mmio is the default; virtio-pci (legacy INTx) works with this project's libkrun patch 0003.

### Guest-side protocol (vminitd, Apache-2.0)
- **Services:** `containerd.task.v3.Task`, `containerd.vminitd.services.bundle.v1.Bundle`, `….mount.v1.Mount`, `….system.v1.System`, `nerdbox.services.socketforward.v1.SocketForward`, `nerdbox.services.vmevents.v1.Events`.
- **Plus this project's own** `containerd.vminitd.services.clock.v1.Clock` ([guest/vminitd/clock](../guest/vminitd/clock/clock.go)).
- **Stdio:** `stream://ID` URIs, each a vsock connection to port 1026.

## 4. Acceptance checklist

1. Boot the kernel with the command line above and reach vminitd in under 1 s.
2. vminitd dials vsock 1025; ttrpc `Create` succeeds.
3. A VMDK composite of N erofs files appears as one GPT disk with N partitions; the ext4 writable layer mounts read-write and survives a hard stop.
4. virtio-fs shares a host folder read-write, honours read-only shares, and shows host-side edits in the guest.
5. virtio-net passes the box's traffic through the engine's netstack (DNS, TCP, published ports).
6. vsock 1026 streams carry stdio for `exec` and a TTY session with `ResizePty`.
7. Memory is committed on demand and returned through free page reporting.
8. Guest time stays correct across host sleep.
9. Kill, Delete and Shutdown end cleanly and the process exits.
10. Docker inside the box: `dockerd` starts on `docker.img` and runs a container.

elpis-shim passes all ten on a real box on Windows. On Linux, 8 is untested. See its [README](../crates/elpis-shim/README.md).

## 5. libkrun: what needed fixing

| Patch | Problem |
|---|---|
| `0001-windows-external-kernel` | External kernels were disabled on Windows. Added an ELF `PT_LOAD` loader entered through the 64-bit boot protocol (Windows vCPUs have no PVH setup). |
| `0002-windows-virtio-rtc` | virtio-rtc was Linux-only (`clock_gettime`, `timerfd`). Added Windows clocks and an EventFd-based alarm timer. |
| `0003-whp-forward-apic-eoi` | WHP `ApicEoi` exits were ignored, so the userspace IOAPIC never cleared Remote-IRR and virtio-pci (level-triggered INTx) stalled after the first interrupts. |
| `0004-windows-fs-read-at-eof` | A virtio-fs read at or past end of file returned Windows' `ERROR_HANDLE_EOF` (38) unmapped, which the guest read as `ENOSYS`; programs that read a shared file until EOF (Python, uv, Go, `docker compose`) failed with "Function not implemented". It now returns 0 bytes. |
| `0005-windows-fs-no-stdout-in-errors` | `win_err_to_linux` printed to stdout, which panics when the shim's stdout is a closed pipe. The panic killed the single virtio-fs worker thread, so every request on every shared folder hung afterwards. A failed symlink (no symlink privilege) was enough to trigger it; it now returns `EPERM`. |
| `0006-windows-virtiofs-guest-names` | The Windows virtio-fs passthrough joined guest file names onto host paths with `Path::join`; a name with a drive or root prefix (`C:`, `\\?\C:\...`) replaced the share root, so the guest could open host paths outside the share, and `:` addressed NTFS alternate data streams. Names are now checked to be one plain component (lookups get ENOENT, other operations EINVAL). |
| `0007-windows-virtiofs-rename-paths` | The Windows virtio-fs passthrough kept the old host path of a renamed file or directory until the guest looked it up again (up to 5 s). Linking or truncating a renamed file, and most work inside a renamed directory, failed with ENOENT; if the old name had been reused, a link picked the wrong file and a new file landed in the wrong directory. A rename now updates the path of what moved and of everything known inside it. |
| `0008-windows-virtiofs-unlink-paths` | The Windows virtio-fs passthrough keeps one host path per file, the name looked up last. Removing that name left the path pointing at it, so for up to 5 s linking or truncating the file through another hard link failed with ENOENT or, if the removed name had been reused, a link picked the wrong file. An unlink now switches to a remaining link, and only to one in a directory the guest has looked up, because links can also be outside the share. |
| `0009-windows-virtiofs-replaced-links` | Renaming a file over one of another file's hard links left the replaced file's recorded path at that name, now the other file. For up to 5 s, linking the replaced file through its other names linked the wrong file. A rename now switches the replaced file to a remaining link, as an unlink does. |
| `0010-virtiofs-guest-names` | The virtio-fs server checked guest file names only for NUL bytes, and the Linux passthrough hands them to `openat`, `unlinkat` and the like, so a hostile guest kernel could send `../x` or `/etc/passwd` and read, make, remove or move host files outside the share. The server, which every host shares, now answers EINVAL to any name that isn't a single directory entry. (0006 stays, for names that only Windows misreads.) |
| `0011-linux-virtiofs-simplified-permissions` | The `LinuxSimplified` permissions the shim uses were refused on Linux hosts, and the default ones need root: a box user whose uid isn't yours couldn't create files. On Linux, too, files now look owned by whoever asks, `chown` is ignored, and everything is created as the user running the VM. Setuid and setgid bits aren't stored and device nodes are refused, since those files are yours on the host. |
| `0012-windows-virtiofs-symlinks` | The Windows virtio-fs passthrough opened paths as Windows does, following symlinks. A hostile guest kernel could open a symlink, or go through it, and reach any host file it named; an ordinary one could too, through a junction whose target passes through a symlink, or a folder that another box swapped for one. Windows is now told to refuse links in every path (`OBJ_DONT_REPARSE`), and the guest gets ELOOP. Junctions are still followed, but not through a symlink. The streams behind `LinuxComplete` ownership and xattrs, which the shim doesn't use, are still opened by path. |
| `0013-windows-virtiofs-file-handles` | The Windows virtio-fs passthrough gave the guest the Win32 handle of an open file as its number, and used whatever number came back as a handle, without checking it. A hostile guest kernel could read, write, resize or close anything the VM's process had open, through a read-only share too (there without writing). Handles are now numbers from a counter, looked up with their inode in a table of the files the guest has open; anything else gets EBADF. |
| `0014-windows-virtiofs-share-files` | The Windows virtio-fs passthrough opened every file itself, so the VM's process had to keep the right to open files by name. Everything that takes a name or a file ID is now behind a trait, `ShareFiles`, which by default does it with the process's own rights as before; the shim has the engine do it ([above](#shared-folders-on-windows)). |

Also learned:
- the guest needs ACPI even on MMIO (seen on WHP; used on KVM too)
- virtio-fs needs absolute host paths
- on Windows, an open folder can be made a junction with no more than the right to write its attributes
- on Linux, the shim [confines itself](#confinement-on-linux) before it starts any thread, and on Windows it is [started confined](#confinement-on-windows) ([security](security.md#things-to-know)); a new file or device it needs goes in `confine.rs`
- on Linux, a share keeps a file open for every file the guest has looked up, so the shim raises its limit on open files
- with no terminal attached, `hvc0` output reaches the host through libkrun's log
