# Credentials: the API key proxy

Agents need API keys, but a key inside a sandbox can be read and sent anywhere by whatever runs there. Elpis keeps keys on the host and adds them to the box's requests on the way out.

## Using it

```bash
elpis-run.exe secret set anthropic
```

Type the key at the hidden prompt, or pipe it on stdin. Then start (or restart) the box; secrets apply to boxes started after they're set. A stored key isn't used by any box until you let that box use it:

```bash
elpis-run.exe secret grant mybox anthropic
```

| Command | Does |
|---|---|
| `secret set SERVICE` | Store or replace the key for a kit service: `anthropic`, `openai`, `github`, `google`, `groq`, `openrouter`, `xai`, … |
| `secret ls` | List the services that have a key |
| `secret ls BOX` | List the services the box's kit can use a key for, whether a key is stored, whether this box may use it, and where it would be sent |
| `secret grant BOX SERVICE…` | Let a box use the stored key for a service |
| `secret revoke BOX SERVICE…` | Stop a box using it |
| `secret rm SERVICE` | Remove a key |

Keys are stored in **Windows Credential Manager** as generic credentials named `elpis/SERVICE`, protected by your Windows account.

## Which boxes may use a key

A box starts with no keys. You give it one per service, in any of these ways:

- **`elpis-run run`** asks, the first time it opens a box whose kit can use a key you have stored. Your answer is remembered either way. With no console to ask at, the answer is no.
- **`--secret SERVICE`** on `run` or `create`, or `secret grant`, at any time.
- **The Keys tab** in the [desktop app](gui.md#keys) and the [dashboard](tui.md#keys). The desktop app also asks when you make a box.

What a grant covers:

- **One box.** A copy of the box, a box from a template of it, and a new box with the same name all start with no keys.
- **One service, on the hosts the box's kit listed when you gave it.** If a newer version of the kit wants the key sent to another host as well, it isn't sent there until you grant it again; `secret ls BOX` and the box's log say so.
- **Until you take it away.** Granting applies when the box next starts. Revoking applies at the box's next request, even while it runs. A connection already upgraded to a WebSocket stays open until it closes.

Removing a key with `secret rm` leaves the grants, so the same boxes use the next key you store for that service.

Grants are kept in `credential-grants.json` in the box's folder. If that file can't be read the box gets no keys, and changes are refused until you fix or delete it.

Boxes made before grants existed have none: `run` asks when you next open them, and in the desktop app and the dashboard the box's log names each key it may not use yet.

## What happens

The box's kit describes, per service, which environment variable the agent reads and how a key goes on the wire (for example: on requests to `api.anthropic.com`, set `x-api-key: KEY`).

1. **Inside the box** the variable (such as `ANTHROPIC_API_KEY`) is set to the placeholder `proxy-managed`. The agent starts normally and sends that placeholder.
2. **At the network stack**, a connection to port 443 of a listed domain, for a service with a stored key that this box was granted, is intercepted instead of relayed. The stack completes TLS with the box using a certificate for that host signed by Elpis's CA, reads each HTTP/1.1 request, sets the kit's header to the real key, and sends the request over a new, fully verified TLS connection to the real server (public roots). Responses pass through as they are.
   The flow is matched to a credential by the names the box resolved for the destination address, and an address can be shared, so the stack also checks the box itself: the TLS server name it asks for and each request's `Host` header must be the credential's domain. A box that asks for another name at that address is disconnected, and a request naming another host, in its `Host` header or as a whole URL, goes through without the key. This is what stops a box from borrowing a key by using a shared address.
   A request that the server might read differently from Elpis (two lengths, a line break inside a header, and so on) ends the connection. Otherwise a box could have the key written into a body, and read it back from a service that stores bodies.
3. **Everything else** — other domains, services without a key or a grant — is relayed untouched; Elpis can't see it.

To make the box trust the interception, at each start Elpis installs its CA certificate in the box's system trust store and sets `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE`. The CA is created once in `%USERPROFILE%\elpis\proxy\` (`ca.pem`, `ca.key.pem`).

## Requirements and limits

- The box must have networking (`--net`; `run`, TUI and GUI always do).
- Only HTTPS to the kit's listed domains is handled, with HTTP/1.1 offered to the box.
- A program that pins certificates or ships its own trust store and ignores the system store and those variables will refuse the connection.
- Subscription sign-in (OAuth token swapping) isn't implemented. Sign in inside the agent instead; that token then lives in the box.

## Security notes

- **The key never enters the box**, but the box can *use* it: anything in the box can send requests to the listed domains and they'll be authenticated. Grant it only to boxes whose contents you would trust with that.
- **Protect `proxy\ca.key.pem`.** Every box trusts this CA for the intercepted domains. The key is a file readable by your Windows account; anyone who obtains it could impersonate those domains to your boxes. Deleting the `proxy` folder makes Elpis generate a new CA on the next start.
- The CA is installed only inside boxes, never in the Windows trust store.
- **A key's scope is whatever the key itself allows**, so create keys with the least privilege you can.
- **Registry logins and Capsule signing keys are never given to a box**, though they are kept in the same store: a kit that names one as its service gets nothing, and it can't be granted.
- **Not yet done:** an encrypted or non-exportable CA key (it is a plain file); CA rotation; and HTTP/2 to the box.

See the [Security model](security.md).
