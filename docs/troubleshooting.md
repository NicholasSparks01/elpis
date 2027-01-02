# Troubleshooting

## Start here

```bash
elpis doctor
```

checks the hypervisor, the shim, the guest, the data folder and the confinement of a VM's process, and says what to do about each problem ([what it looks at](cli.md#doctor)). If it says that boxes can run and yours doesn't, read on.

## Where to look

| Log | Where |
|---|---|
| Engine, network and shim, together | The terminal running `elpis`, or the TUI's **Logs** tab |
| The shim | `BOX\bundle\vm\shim.log` |
| libkrun and the guest console (kernel boot, vminitd) | `BOX\bundle\vm\krun.log`; set `ELPIS_KRUN_LOG=debug` for more |
| Every forwarded Task call | set `ELPIS_SHIM_DEBUG=1` |

`elpis-shim -id x boot-test`, run inside a box's `bundle` folder, prepares and boots the VM exactly as `Create` would and reports whether vminitd connects. It's the quickest way to separate VM problems from engine problems.

## The VM doesn't start

**On Linux, "this machine has no /dev/kvm" or "you may not use /dev/kvm".** The message says what to do: turn on virtualization in the firmware and load the KVM module, or join the `kvm` group and sign in again.

**On Linux, "the VM's process isn't confined".** The kernel is older than 5.19 or doesn't have Landlock turned on (`landlock` is missing from `/sys/kernel/security/lsm`; add it with the `lsm=` boot parameter). Boxes run anyway, with [less protection](security.md#things-to-know).

**On Linux, "the VM's process is only partly confined".** It can open only its box's files, but could connect to the sockets of your other programs. The line in `shim.log` ends with the reason. *"no other process may help it here"*: `sysctl kernel.yama.ptrace_scope` says 2 or 3, or you run Elpis in a container that forbids it; 1, the usual value, is enough. *"this kernel can't pass its system calls on"*: something else, such as a container runtime, already filters Elpis's system calls. Linux 7.1 and newer need neither. Boxes run anyway, with [less protection](security.md#things-to-know).

**On Windows, "the VM's process isn't confined".** The line in `shim.log` ends with the reason. *"this version of Windows runs no VMs for a process that is"*: update Windows. *"it is on a drive without access lists, or on the network"*: move the [data folder](configuration.md#the-data-folder) to an NTFS drive in this PC. *"it isn't yours to let it use"*: the file named belongs to another account or an administrator; put Elpis and its data in folders of your own. *"it wasn't started by elpis"*: sbx or you started the shim. Boxes run anyway, with [less protection](security.md#things-to-know).

**On Windows, "confining the VM's process" failed.** The message names the file. Check that it's there and that you may change its permissions (Properties → Security). If it says "it is a link; remove it", something has put a link where the box's own folder was: remove the link, not what it leads to.

**On Windows, "WinHvPlatform.dll was not found".** Windows Hypervisor Platform is turned off: see the next paragraph.

**The shim exits at once with a hypervisor error.** On Windows, enable *Windows Hypervisor Platform* in Windows features and reboot. Check that virtualization is enabled in firmware (Task Manager → Performance → CPU → *Virtualization: Enabled*).

**The guest isn't found, or Elpis uses sbx.** The guest isn't beside `elpis-shim.exe`. If you downloaded Elpis, unpack the download again and keep its files together. If you built it, run `./scripts/build-guest.sh --install` after `cargo build --release`, or point `ELPIS_KERNEL` and `ELPIS_ROOTFS` at the files. A fresh `cargo clean` removes them too.

**The build fails in libkrun.** Run `./scripts/fetch-libkrun.sh` again; a patch must apply to the pinned commit. If you changed the pin, the patches may need rebasing.

**vminitd never connects.** Look at the end of `krun.log` for the kernel's last lines. A kernel built without ACPI or with the wrong console stalls silently; rebuild the guest unchanged first.

**"sandbox must be started" on Connect.** Harmless at start-up: `Create` hasn't booted the VM yet.

## Pulling an image fails

**"converting to erofs: … invalid chksum @ N" on a large image.** A guest built before `--sort=none` was added to the tools VM's `mkfs.erofs` ran out of room in its `/tmp` on any layer of more than about 1 GB uncompressed, and reported it as a damaged tar. Rebuild the guest with `./scripts/build-guest.sh --install` and pull again; layers already converted are kept.

## The box starts but misbehaves

**The container root is read-only.** The writable layer was damaged, usually by a hard stop. Stop the box, then make a copy with `create NEW --from BOX` (fresh writable layer), or restore from a template.

**Two processes on one box.** Never boot the same box from two programs. `exec` and terminals join the running VM instead; use them.

**Commands with quotes break in PowerShell 5.1.** It strips inner double quotes; wrap the whole command in single quotes.

**"can't be shared with a box: it has Elpis's own data in it".** The folder contains Elpis's [data folder](configuration.md#the-data-folder), as your home folder usually does. Share a folder inside it, such as the project's. If you ran `elpis run AGENT` without a folder, it took the one you were in.

**Symlinks in a shared folder fail with "Operation not permitted".** Windows only lets a program create symlinks with the symlink privilege, which a normal user gets by turning on Developer Mode (Settings > System > For developers). Without it, tools that make symlinks in a workspace (for example a Python virtualenv) fail. Keep such files inside the box, for example `UV_PROJECT_ENVIRONMENT=/home/agent/venv` for uv, or turn Developer Mode on and restart the box.

**The guest clock is wrong.** The shim resyncs at boot, on resume and on host clock jumps. Set `ELPIS_CLOCK_RESYNC_SECS=60` to also resync periodically.

## Network

**Nothing resolves.** Check the **Network activity** tab or the log for `dns` lines. If your host's resolver is unusual (VPN split DNS), set `ELPIS_DNS` to a reachable server.

**A host is blocked.** The log shows `TCP blocked HOST (…)` with the rule or default that decided it. Check `elpis policy --work BOXDIR ls`. Deny rules win over allow rules.

**Connections hang.** With the default set to `ask`, connections no rule covers wait for an answer: check the TUI prompt or `elpis approvals BOX`.

**`host.docker.internal` doesn't connect.** Host access is opt-in: add `policy … allow host.docker.internal:PORT` (the log shows `host access is opt-in` when this is why). The service must also listen on Windows `127.0.0.1` or all interfaces.

**A published port doesn't answer.** The server in the box must listen on `0.0.0.0` (or the container's address), not only `127.0.0.1` inside the box.

## Credentials

**The API returns "invalid key" / 401.** Check with `elpis secret ls BOX` that a key is stored and that the box is granted it (`secret grant BOX SERVICE`), then restart the box (secrets apply at start). Each injected request logs a `proxy` line (`HOST: HEADER added for SERVICE`); if none appears for the API host, the request isn't going to a domain the kit lists.

**The agent asks to sign in although another box is signed in.** Check `elpis secret ls BOX`: the service must show `signed in` and be granted to this box, on all its hosts. Grant it with `secret grant BOX SERVICE` and restart the box. If `secret ls` says the sign-in can't be read, or the box's log says the provider refused the refresh, sign in again inside a box that is allowed the service.

**Signing in fails with "elpis: …".** Elpis withheld the provider's answer, and the message says why. For "a sign-in to another account is already kept", run `elpis secret logout SERVICE` first. If Elpis can't read the provider's answer, `secret revoke BOX SERVICE` and restart the box to sign in without Elpis; the tokens then live in the box.

**"no desktop keyring" or "the desktop's keyring is locked" (Linux).** Keys and sign-ins are kept in the desktop's keyring. Start one (GNOME Keyring or KWallet) or unlock it by logging in to the desktop. You don't have to store the keys or sign in again; an agent that got an HTTP 502 saying this can just try again, though a box that started without its API keys has to be restarted. On a machine without a desktop, see [Without a keyring](credentials.md#without-a-keyring-linux).

**TLS errors from the agent.** The program doesn't trust the box's system store or `NODE_EXTRA_CA_CERTS`. Point its own CA setting at `/usr/local/share/ca-certificates/elpis-proxy.crt`.

**After upgrading, every intercepted request fails.** Delete `%USERPROFILE%\elpis\proxy\`; a new CA is made and installed on the next start.

## Still stuck

Open an issue with the command you ran, the box's kind (kit, image, template), and the relevant lines of `shim.log` and `krun.log`. Remove any keys, tokens or private host names first.
