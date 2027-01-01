# Networking and egress policy

## How a box reaches the network

A box has no network until it's started with `--net` (`run` and the TUI always use it). Its NIC is then wired to Elpis's own user-space network stack on the host, not to a Windows virtual switch:

```
container 172.17.0.1 ─ bridge in the VM ─ eth0 ─ virtio-net
   ─ <box>\net.sock (length-prefixed Ethernet frames)
   ─ smoltcp gateway 172.17.0.0 ─ policy check ─ Windows sockets ─ the internet
```

- **TCP:** each connection the guest opens is accepted by the stack, checked against the policy, then made again from Windows as a normal socket. The box never has raw access to your network; it can only make connections Windows makes on its behalf.
- **DNS:** the gateway (`172.17.0.0:53`) answers DNS. Queries go to the host's first resolver (`ELPIS_DNS` overrides, `1.1.1.1` if none is found). Answers label connections by host name, which is what name-based rules match.
- **UDP:** other UDP is relayed only when the policy allows it.
- **ICMP:** answered by the gateway itself (ping the gateway works; ping beyond it doesn't).
- **The host:** `host.docker.internal` resolves to the gateway, and connections to the gateway go to Windows `127.0.0.1`. This is **off unless you allow it** (see [Reaching the host](#reaching-the-host)).
- **Published ports** go the other way; see [Usage](usage.md#published-ports).

## The policy

Each box has `network-policy.json` with a default action and a list of rules. Decisions:

1. A matching **deny** rule blocks.
2. Otherwise a matching **allow** rule (or a one-off grant) allows.
3. Otherwise the **default** applies: `allow`, `deny` or `ask`.

Host access is the exception: see [Reaching the host](#reaching-the-host).

### What a new box starts with

Nothing is open by default. Every box gets an explicit `network-policy.json` when it is made:

| Box | Default | Rules |
|---|---|---|
| From an image (`create --image`) | `deny` | none: it is offline |
| From a kit (`run`, `create --kit`) | `deny` | the kit's own domains |
| From a Capsule | `deny` | exactly what you granted |
| A kit box made in the TUI | `ask` | the kit's own domains; anything else waits for your answer |
| A copy (`--from`) or template | the source's | the source's rules |

`--network deny|ask|allow` on `run` and `create` picks another start (not for Capsules, whose grants are their whole network): `ask` suits a shell you are watching, `allow` a trusted environment. `allow` opens the internet and your LAN; see [hardening](#recommended-hardening). Change it later with `policy default`.

Changes apply live: the file is reloaded when it changes, and future connections use it (open connections are not cut).

### The policy file fails closed

The policy is a security boundary, so a policy that can't be trusted means **no network**, never open network:

- A missing file, an unreadable one, invalid JSON, an unknown field or a bad pattern: every connection is denied. The reason is logged when the box starts and shown by `policy ls`. Boxes made before this change that never had a file are in this state: run `policy default allow` (or `ask`) to give them one.
- Changes are refused while the file is broken, so a hand-edit isn't overwritten. Fix the file, or delete it and set a default.
- Changes are written to a temporary file, read back and checked, then renamed over the old one. A failed write leaves the previous policy in place, in memory and on disk.
- If the file is edited into something invalid while a box runs, the box goes deny-all at once and returns to the rules when the file is valid again.

### Patterns

| Pattern | Matches |
|---|---|
| `example.com` | exactly that host |
| `*.example.com` | any subdomain, not `example.com` itself |
| `**.example.com` | `example.com` and any subdomain |
| `**` | everything |
| `1.2.3.4` | that IPv4 address |
| `10.0.0.0/8` | an IPv4 CIDR |
| any of the above + `:443` | only that port |

Name rules match the name the box looked up through the gateway's DNS. A connection to a bare IP the box didn't resolve is matched only by IP and CIDR rules, so a strict policy should use `deny` as its default rather than relying on name denies.

### How names are tied to connections

TCP carries no hostname, so Elpis infers it from the DNS answers the box received. An address can serve many names, answers change, and a name can point anywhere, so the inference is deliberately cautious:

- **Every name, not "the" name.** For each address the stack remembers all names the box recently resolved to it, each for its answer's TTL (kept at least 5 minutes, since clients reuse addresses long after the TTL, and at most 1 hour; at most 16 names per address and 4096 addresses). A connection is judged against all of them: any name that is denied denies it, then any that would ask makes it ask, and it is allowed only if every name is. If the box resolved `api.example.com` (allowed) and `other.test` (not) to the same address, a connection to that address is not allowed by the first name's rule.
- **Only the question's own records.** An answer teaches the stack an address only if its A record belongs to the name the box asked about or to its CNAME chain. The policy sees the name the box asked for, not a CNAME target (a CNAME target is chosen by whoever runs that zone). Failed lookups and records for other names teach nothing.
- **Names don't open private addresses.** A name that resolves to a private, loopback, link-local or carrier-grade-NAT address (`10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`, `100.64/10`) is matched by its address only: a rule like `**.example.com` can't be turned into LAN access by a subdomain that resolves to your router (DNS rebinding). Allow the address or CIDR itself if you mean it; with `ask`, the prompt names the address.
- **A hostname allow is not an authorization for a service.** It says the box may open connections to addresses it resolved under that name. It says nothing about which site, path or tenant answers on a shared address or CDN. For credentials, the proxy additionally requires the box's TLS server name and each request's `Host` header to be the credential's own domain, and otherwise adds nothing ([Credentials](credentials.md)).

### Commands

```bash
elpis policy --work %USERPROFILE%\elpis\BOX ls
```

```bash
elpis policy --work %USERPROFILE%\elpis\BOX default deny
```

```bash
elpis policy --work %USERPROFILE%\elpis\BOX allow "**.github.com"
```

`deny PATTERN` and `rm ID` complete the set. In the TUI, the **Network rules** tab does the same (`n`, `d`, `D`), and the **Network activity** tab shows every host the box contacted with `b`/`w` to block or allow it.

### Reaching the host

Services on Windows `127.0.0.1` (a local model server, a database, your dev tools) are reachable only when a rule **names the host**: `host.docker.internal`, `gateway.docker.internal` or `172.17.0.0`, optionally with a port. Broad allows (`**`, CIDRs) and an `allow` default don't open it. With an `ask` default you're asked, as for any other host. Deny rules, including broad ones, still apply.

To let a box reach Ollama:

```bash
elpis policy --work %USERPROFILE%\elpis\BOX allow host.docker.internal:11434
```

Give the port: without one, the box can reach every service listening on the host's loopback.

`--host-port PORT` is a separate, explicit forward of one port and isn't affected by the policy.

### Limits

A box can't use up the host's memory, threads or sockets through its network. Per box:

| What | Limit |
|---|---|
| Concurrent TCP connections | 256 (`ELPIS_MAX_CONNECTIONS` changes it); more are refused and logged. One the box has dropped counts until the host is done with it too, usually within 10 seconds |
| UDP destinations | 64, with 32 Windows sockets each; quiet ones close after 2 minutes |
| Hosts waiting for an answer in `ask` mode | 32; further new hosts are denied until some are answered or expire |
| Queued data per connection | 16 chunks up from the box and 1 MB down to it; past that, the box's TCP window closes (or the real socket stops being read) so it can't make the host buffer without bound |
| A connection with no traffic | closed after 30 minutes (ports you publish are exempt) |
| Distinct destinations in the activity list | 2048; more share one `(other destinations)` row |

CPU and memory per box are the box's own settings (`--cpus`, `--memory`); disk use is bounded by the sizes of its disks. See [Security model](security.md#not-in-scope) for what isn't limited yet.

### Ask mode

With the default set to `ask`, a TCP connection no rule covers is held: the stack doesn't answer the box's SYN, the guest retries, and meanwhile the host is listed as waiting. The TUI pops up a prompt (allow always, allow once, deny always, not now); from the CLI:

```bash
elpis approvals BOX
```

then answer with `policy … allow HOST` or `deny HOST`. The box's next retry goes through or is refused. Unanswered requests expire; UDP isn't held, so for UDP an unanswered ask is a deny.

## Recommended hardening

New boxes start locked (see [What a new box starts with](#what-a-new-box-starts-with)). If you open a box with `--network allow` or `policy default allow`, or to tighten one further:

1. Keep the default at `deny` (or `ask`) and allow only what the agent needs.
2. Keep host access off, or allow single ports (`host.docker.internal:11434`) rather than the whole host.
3. **Deny your LAN** if you keep `allow`: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
4. Publish ports on loopback only (the default).

See the [Security model](security.md) for what the policy does and doesn't protect against.
