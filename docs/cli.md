# Command-line reference

The program is `elpis`. With no command it opens the [dashboard](tui.md). `elpis help COMMAND` prints the full options for any command, and `elpis --version` prints the version. This page lists every command; the [usage guide](usage.md) shows how they fit together.

Options written `[IP:]HOST:BOX` describe a published port: a port on your computer forwarded into the box. Without an IP it listens on loopback only.

## Checking this computer

### `doctor`

```bash
elpis doctor
```

Says whether boxes can run on this computer, and what to do about each problem. The exit code is 0 if they can, and 1 if they can't. It starts no VM, leaves your boxes alone, and can be run at any time.

| Check | What it looks at |
|---|---|
| Data folder | The [data folder](configuration.md#the-data-folder) can be made and written to, and has working file locks |
| Shim | `elpis-shim` is beside `elpis`, starts, and is of the same version |
| Hypervisor | Windows Hypervisor Platform is on; on Linux, you may use `/dev/kvm` and it can make a VM |
| Guest | The guest's kernel and rootfs are there and can be read |
| Confinement | A process started the way a box's VM is can be [confined](security.md#things-to-know), in an AppContainer on Windows, with Landlock and a filter for system calls on Linux. Where it can only partly or not at all, boxes run with less protection, so this is a warning and the exit code stays 0 |

## Running agents and boxes

### `run`

```bash
elpis run AGENT [WORKSPACE] [options]
```

Runs an agent like `sbx run`: it fetches the kit, pulls its image, makes a box for `WORKSPACE` (default: the current folder; not one [with Elpis's own data in it](security.md#things-to-know), such as your home folder), starts it and opens the agent in your terminal. If a box with that name already exists it is reused. `AGENT` is a kit name (`opencode`, `claude`, `codex`, …), a kit reference such as `sbx/opencode-kit:1.0.0`, or an existing box's name.

| Option | Meaning |
|---|---|
| `--name NAME` | Box name (default: `AGENT-FOLDER`) |
| `--with KIT` | Add a mixin kit, for example `--with neovim` (repeatable) |
| `--shell` | Open a shell instead of the agent |
| `--cpus N`, `--memory MB` | Virtual CPUs and memory |
| `--docker`, `--no-docker` | Force a Docker engine inside the box on or off (default: on when the image asks for one) |
| `--docker-size SIZE` | Size of the box's Docker disk, for example `20g` (default `10g`) |
| `-p`, `--publish [IP:]HOST:BOX` | Publish a port (repeatable) |
| `--auto-stop SECONDS` | Stop the box this long after its last terminal closes; `0` keeps it running (default 30) |
| `--network POLICY` | Network a new box starts with: `deny` (the default: only the kit's own domains), `ask` (hold each new host for your answer) or `allow` (open; see [Networking](networking.md#what-a-new-box-starts-with)) |

### `create`

```bash
elpis create NAME (--kit KIT | --image IMAGE | --template T | --from BOX) [options]
```

Makes a box without starting it. Exactly one source: an sbx kit, any image (run as-is), a saved template, or a copy of another box (same layers, empty writable layer). It takes the same options as `run` (`--workspace DIR`, `--with`, `--cpus`, `--memory`, `--docker`, `--no-docker`, `--docker-size`, `-p`, `--auto-stop`, `--network`, `--secret`).

### `ls`

Lists boxes with their state, CPUs, memory and where they came from. The state is one of `created`, `prepared`, `starting`, `running`, `stopping`, `stopped`, `failed` or `recovery`; see [Box states](architecture.md#box-states). A failed or interrupted box shows why on the next line.

### `rm`

```bash
elpis rm NAME
```

Deletes a stopped box and its writable layer. Shared Windows folders and templates are kept.

### `exec`

```bash
elpis exec BOX [-i] [-t] [-u USER] [-w DIR] [-e KEY=VALUE] COMMAND...
```

Runs a command in a box, starting the box for it if it isn't running. `-t` gives a terminal session and `-i` keeps stdin open (only with `-t`); `-u` is a user name from the image or `UID[:GID]`; `-e` is repeatable. Output is passed through. Exit codes: the command's own, 125 when it couldn't be run, 127 when it wasn't found, 130 when Elpis was told to stop (Ctrl-C) while running a box it had started, which it then stops in order.

### `ports`

```bash
elpis ports BOX [-p [IP:]HOST:BOX] [--unpublish HOST_PORT]
```

Lists, adds (`-p`) or removes (`--unpublish`) a box's published ports. They are saved with the box and applied when it starts.

### `attach`

Joins a VM that is already running (started by the TUI) over the shim's pipe and opens a terminal in it. It is what the TUI runs to open a terminal, and it needs `--address`, `--work`, `--id` and `--ns` (the pipe is in the log); you rarely type it yourself. `--exec COMMAND` runs a command and prints its output instead; `--tty COMMAND` opens a terminal session (default `bash`).

## Images and kits

### `kits`

Lists the kits published under `docker.io/sbx`, agents first.

### `pull`

```bash
elpis pull WHAT [--image]
```

Pulls a kit's image (or, with `--image`, any image reference) and converts its layers for the VM, without making a box.

### `images`

Lists pulled images.

### `rmi`

```bash
elpis rmi REFERENCE
```

Removes a pulled image and any layers nothing else uses.

## Templates

A template freezes a stopped box's writable layer so new boxes start with everything installed and configured.

| Command | What it does |
|---|---|
| `template save BOX NAME` | Save a stopped box as a template |
| `template ls` | List templates |
| `template rm NAME` | Remove a template no box uses |

## Network policy

### `policy`

```bash
elpis policy --work FOLDER [ls | allow PATTERN | deny PATTERN | rm ID | default ACTION]
```

Shows or changes a box's egress policy; it applies live to a running box. `--work` is the box's folder under your data folder. See [Networking and policy](networking.md) for the pattern syntax.

| Subcommand | What it does |
|---|---|
| `policy ls` | List the default and the rules (the default when no subcommand is given). Says so when the file can't be used, in which case the box is denied everything |
| `policy allow PATTERN` | Allow a host pattern: `example.com`, `*.example.com`, `**`, `1.2.3.4`, `10.0.0.0/8`, optionally `:PORT` |
| `policy deny PATTERN` | Deny a host pattern (deny beats allow) |
| `policy rm ID` | Remove a rule by its id |
| `policy default ACTION` | What happens when no rule matches: `allow`, `deny` or `ask` |

### `approvals`

```bash
elpis approvals BOX
```

Lists the hosts a running box is waiting on when its policy default is `ask`. Answer with `policy --work … allow HOST` or `deny HOST`.

### `events`

```bash
elpis events BOX [-n COUNT] [-f] [--json]
```

Shows what has happened to a box: it was created, it changed state, the VM and agent started, connections were allowed, blocked or held for approval, a stored key or sign-in was added to a request, the container exited. It reads the file the box's owner writes, so it works from any process, running or not. `-n` is how many of the latest events to show (default 20), `-f` keeps printing new ones, and `--json` prints one JSON object per line. The events and their fields are described in [Events](architecture.md#events).

## Secrets

Keys for the credential proxy and for registries are kept in Windows Credential Manager or, on Linux, the desktop's keyring; subscription sign-ins made in boxes in an encrypted file. See [Credentials](credentials.md).

| Command | What it does |
|---|---|
| `secret set SERVICE [--value V]` | Store the secret for a service (`anthropic`, `openai`, `github`, …). Reads stdin, or prompts without echo; `--value` is visible in shell history |
| `secret ls [BOX]` | List the services that have a secret, and the sign-ins kept; with a box, the keys and sign-ins its kit can use and whether the box may |
| `secret grant BOX SERVICE…` | Let a box use the stored key or sign-in for each service, on the hosts its kit lists. Applies when the box next starts |
| `secret revoke BOX SERVICE…` | Stop a box using it. Applies at its next request, even while it runs |
| `secret rm SERVICE` | Remove a service's secret |
| `secret logout SERVICE` | Forget a [subscription sign-in](credentials.md#subscription-sign-ins). Boxes stop using it at their next request; it isn't ended at the provider |

## Capsules

[Capsules](capsules.md) are portable agent packages. `NAME@VERSION` means a built Capsule such as `myteam/tool@1.0.0`; `NAME` alone means its highest version.

| Command | What it does |
|---|---|
| `capsule build [DIR] [--force]` | Validate a Capsule folder (or its `capsule.yaml`) and store it as `NAME@VERSION`; `--force` replaces a version built with different content |
| `capsule ls` (or `list`) | List built Capsules |
| `capsule inspect TARGET [--json] [--remote]` | Show what a Capsule runs and asks for: a built `NAME[@VERSION]`, a folder, or with `--remote` a registry reference (manifest only) |
| `capsule verify REFERENCE [--require-signed]` | Check files, payload and signatures against your trust policy; exit 1 on a failure |
| `capsule run REFERENCE [WORKSPACE] [options]` | Make a box (asking what to grant) and open its agent. Options: `--name`, `--yes`, `--allow-unsigned`, `--shell`, `--cpus`, `--memory`, `-p [IP:]HOST:BOX`, `--auto-stop` |
| `capsule rm NAME@VERSION` | Remove one built version |
| `capsule push REFERENCE TO [--force]` | Upload to an OCI registry as `TO/NAMESPACE/NAME:VERSION`, with your signatures |
| `capsule pull REFERENCE [--force]` | Download `REGISTRY/NAMESPACE/NAME:VERSION` (or `@sha256:…`) into your store |
| `capsule search [WORDS…] [--registry R] [--local] [--all-versions]` | Find Capsules in your store, or in a registry that lists its repositories |
| `capsule fork SOURCE NAME [--dir DIR] [--version V]` | Start your own Capsule from one: an editable folder with its lineage recorded |
| `capsule keygen NAME` | Make a signing key (private half kept with your stored keys); prints the public key |
| `capsule keys` | List your signing keys with their public keys |
| `capsule sign REFERENCE --key KEY` | Sign a built Capsule |
| `capsule trust add NAME ed25519:… --namespace NS` | Trust a key for the named namespaces (repeatable; `*` for all) |
| `capsule trust ls` | List trusted keys and the policy |
| `capsule trust rm NAME` | Stop trusting a key |
| `capsule trust require on\|off` | Make `capsule run` refuse Capsules without a signature from a trusted key, or stop |

## Low-level mode

### `boot`

Boots one work folder in the foreground, which is useful for debugging:

```bash
elpis boot --work %USERPROFILE%\elpis\mybox --net --shim-log warn --exec "uname -a" --then-stop
```

| Option | Meaning |
|---|---|
| `--work DIR`, `--id`, `--ns` | Work folder, container id and containerd namespace |
| `--shim krun\|sbx\|PATH` | Which shim to drive (see [Configuration](configuration.md)) |
| `--net` | Give the VM a network through Elpis's stack (internet, DNS, policy, credential proxy) |
| `--host-port PORT` | Let the container reach Windows `127.0.0.1:PORT` (repeatable) |
| `--exec COMMAND` | After start, run `COMMAND` in the container with `sh -c` (repeatable) |
| `--tty COMMAND` | After start, open `COMMAND` (for example `bash`) in a real terminal session; the container stops when it exits |
| `--then-stop` | Stop the container after the `--exec` commands instead of waiting |
| `--no-stdio` | Don't give the container stdout and stderr pipes |
| `--shim-log all\|warn\|off` | Which shim log lines to show |
| `--debug` | Pass `-debug` to the shim |
