# Security model

Elpis exists to let coding agents run with broad freedom inside a box while limiting what they can do to your machine, your network and your credentials. This page says what it isolates, what it trusts, and where the edges are. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Threat model

**Assumed hostile:** everything inside the box: the agent, the code it writes and runs, packages it installs, containers it starts with Docker inside, and any prompt injection that steers it.

**Trusted:** the host (Windows or Linux) and your account, the Elpis binaries, the guest kernel and rootfs you built, libkrun, WHP or KVM, and the images and kits you chose to run (their content is untrusted at runtime but you chose the supply).

**Goal:** hostile code in a box can't read or change host files beyond what you shared, can't reach network destinations the policy forbids, and can't obtain the API keys and sign-in tokens the proxy holds.

## Boundaries

| Boundary | Mechanism |
|---|---|
| **Hardware virtualization** | Each box is its own VM under Windows Hypervisor Platform, or KVM on Linux, with its own Linux kernel. A kernel exploit inside the box gives control of that VM, not the host. |
| **VMM process** | libkrun runs inside `elpis-shim`, a normal user-mode process with your account's rights. Its device emulation (virtio-blk, -fs, -net, -vsock) is the main attack surface reachable from the guest. |
| **Files** | The box sees only its own disks and the folders you share. Shares are read-write unless you mark them read-only (TUI filesystem rules). Shares give the box whatever access your account has to that folder. |
| **Network** | The box has no raw network access; the host stack makes each connection for it after a policy check ([Networking](networking.md)). |
| **Credentials** | Keys stay in Credential Manager and sign-in tokens in an encrypted file. Both are added outside the box, only for boxes you granted them to ([Credentials](credentials.md)). |
| **Container in the VM** | crun runs the agent as a container inside the VM, a second, weaker layer. Docker inside the box is fully inside the VM. |

## Things to know

- **New boxes start with no network** beyond a kit's own domains (`deny` by default; `ask` for kit boxes made in the TUI). `--network allow` or `policy default allow` opens the internet and your LAN, which a prompt-injected agent will use. A policy file that is missing, unreadable or invalid means *deny everything*, and a failed change keeps the previous policy ([Networking](networking.md#the-policy-file-fails-closed)).
- **Hostname rules are not service authorization.** A name rule matches the names the box resolved for an address; a shared address (a CDN, shared hosting) serves other names too, so an address is allowed only if every name the box recently resolved to it is, and names never open private addresses ([how names are tied to connections](networking.md#how-names-are-tied-to-connections)). Use `host:PORT` rules and `deny` defaults, and don't treat an allowed domain as an allowed service.
- **Host services are opt-in.** Services on Windows `127.0.0.1` are reachable only through a rule that names the host (`host.docker.internal[:PORT]`); allow single ports.
- **Shared folders are the agent's to change.** A read-write workspace means the agent can modify or delete anything in it, including `.git` hooks and scripts that you later run on the host. Review changes before running them outside the box, or share read-only.
- **Granted keys are usable from the box.** A box starts with none and gets each by your [grant](credentials.md#which-boxes-may-use-a-key), for the hosts its kit listed then. The box can't read a key, but it can make authenticated requests to those hosts with it, and nothing narrows what those requests may do (a key's scope is whatever the key itself allows; use a key with the least privilege you can). The proxy adds a key only when the box's TLS server name and the request's `Host` header are the credential's domain. Versions before grants gave a stored key to every box whose kit asked for its service, and would have given a kit a registry login or Capsule signing key it named as one.
- **So are granted sign-ins.** The tokens of a [subscription sign-in](credentials.md#subscription-sign-ins) made in a box that is allowed the service stay on Windows, but the box can use the account within what the sign-in allows, which with some providers may include creating an API key. One sign-in serves every box allowed the service. A sign-in made in any other box is stored in that box, like anything else the agent writes.
- **The proxy CA key is on disk.** `%USERPROFILE%\elpis\proxy\ca.key.pem` is trusted by every box for intercepted domains. Protect it like any credential.
- **Published ports** listen on loopback by default. Binding to `0.0.0.0` exposes the box's service to your network.
- **Templates and box folders hold whatever the box held**, including tokens from signing in inside an agent, unless Elpis keeps that sign-in.
- **Shared-folder file names are restricted.** The shim refuses names containing `:`, `\` or control characters, or carrying a drive or path prefix, so a box can't step outside a share or into NTFS alternate data streams. Shims built before libkrun patch 0006 did not: a box could pass a host path such as `C:` or `\\?\C:\...` as a single file name and reach files outside the share. Rebuild if you run an older shim. On every host, libkrun itself refuses names that aren't a single directory entry (patch 0010): on Linux, `../x` or `/etc/passwd` from a hostile guest kernel would otherwise reach files outside the share.
- **On Linux, what a box writes to a shared folder belongs to you**, whichever user in the box wrote it, so the box can't leave setuid or setgid programs or device nodes there: those bits are dropped and the nodes refused (patch 0011).
- **Elpis's own processes run as you.** They are not sandboxed; a vulnerability in the shim's device emulation or in the engine's handling of guest data (network frames, ttrpc messages, stream data) would run code with your rights. Keep the build current.
- **Images and kits from registries** are pulled over TLS and verified by digest, but their content is only as trustworthy as their publisher.
- **Capsules ask; you grant.** `capsule run` shows what a Capsule requests (network hosts, access to the Windows host) and creates the box only after you approve (or pass `--yes`). The box's network policy is then default `deny` plus an allow rule per granted host. A Capsule's credential requests are not injected yet, and `capsule.lock` in the box folder records what was requested and granted. The Capsule's own code (its install and startup steps, and its payload) still runs inside the box with whatever you granted, so read what you run.
- **Pulled Capsules are untrusted input.** `capsule pull` re-validates the manifest, accepts only plain files and folders inside the manifest's payload targets (no links, `..` or setuid bits, size and entry count capped) and recomputes every digest, but a registry tag can be repointed by whoever can write it. Pull by `@sha256:` digest to pin what you reviewed, and use signatures: a Capsule's signatures (Ed25519 over its name, version, digest and git provenance) count only for keys you trust, per namespace, in `capsule-trust.json`; `capsule trust require on` makes `capsule run` refuse anything without one. Signing keys live in Credential Manager (`capsule-key.NAME`) and can be used by anything running as you. There is no revocation or expiry: remove a lost key from your trust. A registry login is stored in Credential Manager (`registry.HOST`) and sent only to that registry and the token service it names, which must be HTTPS (plain HTTP only for `localhost`).
- **Search results and fork sources are untrusted text and files.** `capsule search` shows names, descriptions and "signatures published" exactly as a registry claims them (control characters replaced, so they can't drive your terminal), and reads manifests only, never payloads. `capsule fork` writes a pulled payload to disk only after re-checking the archive (plain files and folders inside the manifest's targets), refuses file names Windows would misread (reserved device names, `:` streams, trailing dots), and never overwrites an existing file or uses a folder that isn't empty. A fork is unsigned, and its lineage fields are the forker's own claim.
- **Docker Sandboxes compatibility mode** (`--shim sbx`) runs Docker's shim instead; its isolation is Docker's.

## How the boundaries are tested

Besides the unit tests, a separate suite plays the attacker against each boundary: corrupted policy files, hostile DNS answers, payload archives with traversal and links, forged signatures, a guest that never reads, a VM killed mid-write. Each security fix adds a test that fails without it. The tests that need no VM run in CI on every pull request; the ones that boot real VMs (a folder that wasn't shared, a read-only share, the host's loopback, memory under a stalled connection) need a machine with WHP or KVM and are run by hand before a release. The suite is `crates/elpis-security-tests` in the source tree; its README maps each property above to its test.

## Not in scope

- Protection against a compromised host or administrator.
- Side channels between VMs on the same CPU beyond what the hypervisor provides.
- Denial of service against the host by a box using its CPU, memory and disk allocation (boxes are sized, but not otherwise throttled). What a box prints is read in pieces of at most 16 KB, so it can't grow Elpis's memory. The network stack bounds what a box can take through it (connections, UDP sockets, queued data, pending prompts, idle time; see [Limits](networking.md#limits)). Not yet limited: CPU scheduling priority, a cap on concurrently running boxes, and disk quotas on a box's writable layer and Docker disk beyond their configured sizes.
