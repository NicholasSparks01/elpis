# Configuration reference

## Environment variables

Set these in the environment you run `elpis` in; the shim inherits them.

### Engine

| Variable | Default | Meaning |
|---|---|---|
| `ELPIS_HOME` | `%USERPROFILE%\elpis`; on Linux `~/.local/share/elpis` | The data folder |
| `ELPIS_SHIM` | `krun` when Elpis's guest is installed, else `sbx` | Which shim: `krun` (`elpis-shim.exe` beside the program), `sbx` (Docker Sandboxes' installed shim) or a path. `--shim` overrides it per command. |
| `ELPIS_MKFS` | `vm` when the guest is installed, else `sbx` | How layers and disks are formatted: in a tools VM, or with Docker Sandboxes' `mkfs.*.exe` |
| `ELPIS_DNS` | the host's first resolver, else `1.1.1.1` | Upstream DNS server (an IP) |
| `ELPIS_CAPSULE_REGISTRY` | unset | Registry (`REGISTRY[/PREFIX]`) that `capsule search` searches instead of your store; `--registry` overrides it and `--local` ignores it |
| `ELPIS_SECRETS` | unset | Linux only: `file` keeps keys unencrypted in a file only you can read, instead of the desktop's keyring ([Without a keyring](credentials.md#without-a-keyring-linux)) |
| `ELPIS_MAX_CONNECTIONS` | `256` | Most concurrent TCP connections one box may have; more are refused |
| `ELPIS_NET_DEBUG` | unset | Log IPv4 and ARP frames in both directions (very verbose) |

### Shim

| Variable | Default | Meaning |
|---|---|---|
| `ELPIS_KERNEL`, `ELPIS_ROOTFS` | beside `elpis-shim.exe`, else Docker Sandboxes' `libexec` | Guest kernel (ELF `vmlinux`) and VM rootfs (erofs) |
| `ELPIS_KERNEL_ARGS` | none | Extra kernel command-line arguments |
| `ELPIS_VIRTIO` | MMIO | `pci` for virtio-pci instead of virtio-mmio |
| `ELPIS_KRUN_LOG` | warnings | `info` or `debug` for libkrun's log |
| `ELPIS_SHIM_DEBUG` | unset | Log every forwarded Task call |
| `ELPIS_CLOCK_RESYNC_SECS` | none | Also resync the guest clock on this period (it always resyncs at boot, on resume and on host clock jumps) |

## The data folder

`%USERPROFILE%\elpis` (or `ELPIS_HOME`):

| Path | Contents |
|---|---|
| `BOX\` | One folder per box (see below) |
| `standalone\` | The default work folder of the low-level CLI |
| `images\` | Pulled image manifests and configs; `images\layers\` holds converted erofs layers, shared by digest |
| `kits\` | Cached kit specs |
| `templates\` | Saved templates |
| `capsules\NAMESPACE\NAME\VERSION\` | Built Capsules: `capsule.yaml` as written, `payload.tar.gz`, `build.json` with the digests and git provenance, and `signatures\KEYID.json` |
| `capsules\.layers\` | Payloads converted to erofs layers by `capsule run`, shared by boxes from the same build |
| `proxy\` | The credential proxy's CA (`ca.pem`, `ca.key.pem`), and `sign-ins\`: the tokens of [subscription sign-ins](credentials.md#subscription-sign-ins), encrypted for your account. On Linux with `ELPIS_SECRETS=file`, also `secrets.json`: your keys, unencrypted |
| `capsule-trust.json` | Your Capsule signing policy: trusted public keys with their namespaces, and whether `capsule run` requires a signature. A file that can't be read, or lacks `requireSigned` or `keys`, is an error rather than a reset policy, so fix or delete it |

Moving the whole folder is safe while no box is running; point `ELPIS_HOME` at the new place. On another computer or account the sign-ins can't be decrypted, so sign in again there.

## A box folder

| File | What it is |
|---|---|
| `bundle\config.json` | The OCI runtime spec |
| `rootfs.json` | The container's root mounts: the erofs image layers, the writable layer and the overlay |
| `rwlayer.img` | The writable layer: sparse ext4 with a journal |
| `box.json` | Where the box came from (kit, image, template), the agent command, workspace, Docker, ports, auto-stop, kit setup steps |
| `network-policy.json` | Egress policy (created on first use) |
| `credential-grants.json` | Which stored keys and sign-ins the box may use, and on which hosts ([Credentials](credentials.md#which-boxes-may-use-a-key)). No file means none; one that can't be read means none until it's fixed or deleted |
| `capsule.lock` | Boxes made by `capsule run`: the Capsule and digest, what it requested, and what was granted |
| `docker.img` | Docker's disk at `/var/lib/docker`, for boxes with Docker |
| `vol-N.img` | Sized volumes a kit asks for |
| `net.sock`, `sockets\` | The NIC socket and host-port sockets, while running |
| `state\` | Runtime state for other processes: `running.json` (the running shim's address), `approvals.json` (hosts waiting in ask mode) |
| `bundle\vm\shim.log`, `bundle\vm\krun.log` | The shim's log; libkrun's log and the guest console |

Edit `bundle\config.json` and `rootfs.json` only while the box is stopped.

## `network-policy.json`

```json
{
  "default": "deny",
  "rules": [
    { "id": 1, "pattern": "**.anthropic.com", "action": "allow", "created": "2026-11-13T10:00:00Z" },
    { "id": 2, "pattern": "host.docker.internal:11434", "action": "allow", "created": "2026-11-13T10:00:00Z" }
  ]
}
```

`default` is `allow`, `deny` or `ask`; a file that is missing, can't be read or isn't valid means every connection is denied (see [Networking](networking.md#the-policy-file-fails-closed)); rule actions are `allow` or `deny`. Patterns are described in [Networking](networking.md#patterns). The file is reloaded when it changes; prefer `elpis policy` to editing it by hand.

## Annotations

The shim reads containerd/nerdbox's annotations from the spec, under their upstream names. The engine sets them; you rarely need to touch them.

| Annotation | Meaning |
|---|---|
| `io.containerd.nerdbox.resources.cpu`, `.memory` | vCPUs and RAM (MiB) |
| `io.containerd.nerdbox.network.*` | The VM NIC: endpoint socket, MAC, mode |
| `io.containerd.nerdbox.ctr.network.*` | The container's address, MAC and gateway |
| `io.containerd.nerdbox.ctr.dns` | Written verbatim to the container's `/etc/resolv.conf` |
