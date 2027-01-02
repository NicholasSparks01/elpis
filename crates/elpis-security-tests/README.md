# elpis-security-tests

Adversarial and security-regression tests for Elpis. They are not unit tests: each one plays the attacker (a guest, a
name server, a registry, a corrupted file, a second process) against the engine's public API, or against a real box,
and checks that a boundary holds. They run apart from the unit tests so a failure here is unmistakable.

```bash
./scripts/security-tests.sh          # no VM needed; runs in CI on every pull request
./scripts/security-tests.sh --vm     # boots real VMs; needs WHP or KVM, the guest built, `cargo build --release` done
```

The VM tests are `#[ignore]`d, so they show up as ignored (never as silently passing) in a normal run.
`.github/workflows/vm-tests.yml` runs them on Linux for pull requests that could change how a box runs, and on `main`. On
Windows it does only when started by hand with a self-hosted runner (GitHub's can run boxes, but the job isn't set up for them: they can't build the guest), so
run them yourself there. They make their boxes in their own data folder (`ELPIS_TEST_HOME`, else a temp
folder), never in yours, and remove them again. Keep that
folder's path short: on Windows a box's sockets live in it, and it limits a socket path to 107 characters.

## Layout

| Folder | What it holds |
|---|---|
| `tests/network/` | Policy files that must never mean open network; DNS answers that must not widen a rule (shared addresses, CNAMEs, forged records, rebinding); the Windows host's loopback being opt-in. VM: a box can't reach a host loopback service until a rule names it. |
| `tests/filesystem/` | VM (Linux): what a box writes to a share belongs to you and is never setuid. VM: a folder that wasn't shared can't be found from inside; a read-only share can't be written; what was just renamed isn't confused with whatever took its name; a file that loses one of its hard links is still reached by the others; on Windows, a junction doesn't lead through a symlink. Spec: flipping one share leaves the others alone; a folder with Elpis's own data in it is never shared, with a new box or an existing one. Windows: a VM's process that a guest has taken over gets the files of its box's shares from the engine and nothing else, whatever it asks for (`handed_over`). |
| `tests/credentials/` | A key reaches only its kit's domains (suffix, subdomain and spelling tricks); nothing the guest receives contains a key or the CA's private key; a box gets only the keys it was granted, on the hosts granted, until they're revoked; registry logins and signing keys never; a subscription sign-in is used by the same rules, and its tokens never reach the guest. |
| `tests/capsules/` | Hostile payload archives (traversal, links, devices, setuid, bombs); signatures that can't claim a trusted key's identity, replay, or satisfy a namespace they aren't trusted for; tampering; a damaged trust file. |
| `tests/virtualization/` | Two VMs can't share a writable layer; a box whose owner died is `recovery`, not `running`, and recovers without touching its disks; on Windows, a process confined like the VM's can use what it was let in to and nothing else. VM: a box of the same name in another data folder is left alone; a VM killed mid-write comes back clean; the VM's process can use only its own box's files and, on Linux, sockets; `elpis doctor` finds that process confined. |
| `tests/resource_exhaustion/` | The DNS table, the event stream and the event file stay bounded. VM: a guest or remote that never reads can't grow the host's memory; a guest can't open thousands of connections, nor pile them up by resetting them; a box that prints without end can't grow it either. |

`src/lib.rs` holds what the tests share: temp folders, a DNS response builder, and the VM helpers (`TestBox` makes a box
and removes it, `elpis()` finds the built program).

## The properties, and where they are tested

| Property | Test |
|---|---|
| A malformed policy file never means unrestricted access | `network::policy` (every truncation and byte flip of a real policy file, wrong shapes, stray temp files, an edit while a box runs); `policy::tests` in the engine |
| A guest can't reach arbitrary host loopback services | `network::hosts` (every broad rule, every default), `network::dns` (names resolving to the gateway or loopback), VM `network::vm_host` |
| A hostname rule can't be borrowed through a shared address, a CNAME or rebinding | `network::dns` |
| A container can't read unshared Windows directories | VM `filesystem::shares` |
| Acting on a file that was renamed, or lost a hard link, never reaches the file that took its old name | VM `filesystem::shares` |
| A box can't leave a setuid program of yours, or a device node, in a shared folder | VM `filesystem::shares` on Linux; libkrun patch 0011's own tests |
| A file name from the guest can't lead out of a share | libkrun patch 0010's own tests |
| A symlink in a share can't lead a box to a host file (Windows) | libkrun patch 0012's own tests; VM `filesystem::shares` for what a box can try without a hostile kernel |
| A box can't use a file or connection of the VM's process that it wasn't given (Windows) | libkrun patch 0013's own tests |
| A box can't be given Elpis's own data (rules, grants, the proxy's CA key) as a shared folder | `filesystem::own_data` |
| A read-only mount can't be modified | VM `filesystem::shares`, spec test in the same file; `filesystem::handed_over` for what the engine hands over |
| A taken-over VM process can't have the engine open files outside the box's shares (Windows) | `filesystem::handed_over`; `LocalFiles`' own tests in libkrun patch 0014 |
| An agent can't use a credential for an unauthorized service | `credentials::scope`, and the proxy's SNI and `Host` checks in `credproxy::tests` |
| A box can't get a key written into a request body, where a service could hand it back | `credentials::scope` |
| A box can't use a stored key it wasn't granted, or have it sent to a host its kit added later | `credentials::scope`; `credgrants::tests` in the engine |
| A Capsule can't escape its extraction directory | `capsules::archives`, and `capsulestore` / `capsuleremote` unit tests |
| An untrusted signature can't satisfy a trusted namespace | `capsules::signatures` |
| The VM's process can use its own box's files and pipes only, and no network, programs or clipboard (Windows) | `virtualization::contained`; `appcontainer::tests` in `elpis`; VM `contained::the_vms_process_can_open_only_its_own_boxes_files` |
| The VM's process can't open files outside its own box (Linux) | VM `virtualization::confinement`; `confine::tests` and `host::linux::tests` in the shim |
| It can't connect to other programs or boxes, use the network, or share data with programs another way (Linux) | `host::linux::sockets::tests` in the shim; VM `virtualization::confinement` |
| The VM's process keeps none of the files open that whatever started `elpis` had open | `tests/handles.rs` in the shim |
| A VM killed during disk writes recovers without corruption | VM `virtualization::lifecycle` |
| Two VMs can't share a writable layer | `virtualization::lifecycle` (lifecycle claim, with a locked layer standing in for a VM), and VM test with real VMs; an interrupted box whose VM is still up, in `lifecycle::tests` |
| A box can't obtain a sign-in's tokens, use one it wasn't granted, or replace it with another account's | `credentials::sign_in`; `oauth::tests` and `credproxy::tests` in the engine, with a stand-in provider |
| A box can't exhaust host memory by printing without ever ending a line | `resource_exhaustion::output`, and a VM test there |
| A guest can't exhaust host memory through network buffers | VM `resource_exhaustion::network`; downloads through the credential proxy in `credproxy::tests`; the bounded structures in `resource_exhaustion::bounds` |

Where a guest's request can't be forged from inside a box (it takes a hostile guest kernel), the test is in the libkrun
patch that fixes it: names that lead out of a share are refused for every operation
(`patches/libkrun/0010-virtiofs-guest-names.patch`, tested on Linux), and so are symlinks
(`patches/libkrun/0012-windows-virtiofs-symlinks.patch`, tested on Windows) and file handles the guest wasn't given
(`patches/libkrun/0013-windows-virtiofs-file-handles.patch`, tested on Windows). `scripts/security-tests.sh` runs those tests.
Making a symlink on Windows takes Developer Mode or an elevated process; without either, the tests that need one print `SKIPPED`.

## Adding a test

Every security bug becomes a permanent test in the folder that matches what it broke, written so that it **fails without
the fix**. A few rules that keep these tests honest:

- **Include the control.** Show the thing the attack is blocked from working when it is allowed (a rule that names
  the host does connect, a read-write share is writable). A test that only asserts "nothing happened" passes when
  the test itself is broken.
- **Use the public API** (`elpis::...`) or the built programs, not private functions. Internals that need a test of
  their own belong in a `#[cfg(test)]` module next to the code.
- **Never touch the user's data.** Use `temp_dir`, and for VM tests `vm::home()`. Both are removed when the test program
  ends; after a failure they stay in `%TEMP%\elpis-test` until the next test program starts. Set `ELPIS_HOME` only through it.
- **Mark VM tests `#[ignore = "boots a VM: ..."]`** with the same reason text, so `--ignored` finds them and a
  normal run says why they didn't run.
- No personal data in the tests (names, e-mail addresses, user paths): `C:\Users\me\...`, `mybox`.
