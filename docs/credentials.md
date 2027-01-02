# Credentials: API keys and sign-ins

Agents need an API key or a signed-in subscription, but a key or token inside a sandbox can be read and sent anywhere by whatever runs there. Elpis keeps both on the host and adds them to the box's requests on the way out.

## API keys

```bash
elpis secret set anthropic
```

Type the key at the hidden prompt, or pipe it on stdin. Then start (or restart) the box; secrets apply to boxes started after they're set. A stored key isn't used by any box until you let that box use it:

```bash
elpis secret grant mybox anthropic
```

| Command | Does |
|---|---|
| `secret set SERVICE` | Store or replace the key for a kit service: `anthropic`, `openai`, `github`, `google`, `groq`, `openrouter`, `xai`, … |
| `secret ls` | List the services that have a key, and the [sign-ins](#subscription-sign-ins) kept |
| `secret ls BOX` | List the services the box's kit can use a key or sign-in for, what you have for each, whether this box may use it, and where it would be sent |
| `secret grant BOX SERVICE…` | Let a box use the stored key or sign-in for a service |
| `secret revoke BOX SERVICE…` | Stop a box using it |
| `secret rm SERVICE` | Remove a key |
| `secret logout SERVICE` | Forget a sign-in |

Keys are stored where your system keeps passwords:

- **On Windows**, in Credential Manager, as generic credentials named `elpis/SERVICE`, protected by your Windows account.
- **On Linux**, in the desktop's keyring (GNOME Keyring, KWallet or another that provides the Secret Service), as `elpis/SERVICE`. It is encrypted with your login password and unlocked when you log in. If it's locked when a box needs a key, the desktop asks you to unlock it. If you don't, the box starts without its keys, and Elpis says why.

### Without a keyring (Linux)

A server you reach over SSH usually has no unlocked keyring, and storing a key there fails. Elpis doesn't fall back to a file by itself, because the key would then be unencrypted. To choose that, set `ELPIS_SECRETS=file` wherever you run `elpis`:

```bash
export ELPIS_SECRETS=file
elpis secret set anthropic
```

Keys are then in `proxy/secrets.json` in the data folder, readable by your account only. So is the key that encrypts [sign-ins](#subscription-sign-ins), so those are no better protected. Anyone who gets a copy of the folder, such as a backup, has them all. Keys aren't moved between the keyring and the file: after changing the setting, store them and sign in again.

## Subscription sign-ins

Some agents can use a subscription (such as a Claude or ChatGPT plan) in place of an API key. If the box's kit describes how that sign-in works, Elpis can keep it on the host:

1. Let the box use the service: say yes when `run` asks, or use the dashboard's Keys tab or `elpis secret grant mybox SERVICE`. Do this **before** signing in, and restart the box if it's running.
2. Sign in inside the box, the way the agent asks you to.

The real tokens stay on the host. The agent gets placeholders, saves those, and works as usual; Elpis refreshes the tokens when they run out. Every other box you allow the service starts signed in.

- **In a box that isn't allowed the service, a sign-in is the box's own:** the tokens go into the box, as they would on any computer, and Elpis doesn't keep them.
- **One sign-in per service.** The first one made in a box that is allowed the service is kept, and is used by every box allowed it. When the provider's answer says which account it's for, a sign-in to a different account is refused until you run `secret logout`. This is so that a box can't move your other boxes to somebody else's account.
- **An API key wins.** If you have stored a key for the service too, a box starts set up for the key. An agent that sends the sign-in's placeholder anyway gets the sign-in.
- **`secret logout SERVICE`** makes Elpis forget the tokens; boxes stop using them at their next request. It doesn't end the session at the provider. Do that on the provider's site.
- **A sign-in file in the box is replaced** at each start with one holding placeholders, if the box is allowed a sign-in that Elpis keeps. The box's own earlier sign-in is lost.

Tokens are kept in `proxy\sign-ins\` in the data folder, encrypted for your account: on Windows with DPAPI, on Linux with a key that is kept in the keyring. If that is locked, requests that need the sign-in get an error from Elpis that says so and aren't sent on; unlock it and try again, there's no need to sign in again. They can't be read on another computer or by another account (with `ELPIS_SECRETS=file` the key is in the data folder too, so a copy of the folder is enough).

## Which boxes may use a key

A box starts with no keys and no sign-ins. You give it one service at a time, in any of these ways; what follows is the same for keys and sign-ins:

- **`elpis run`** asks, the first time it opens a box whose kit can use a key you have stored, or can sign in. Your answer is remembered either way. With no console to ask at, the answer is no.
- **`--secret SERVICE`** on `run` or `create`, or `secret grant`, at any time.
- **The Keys tab** in the [dashboard](tui.md#keys), which opens after you make a box that could use one.

What a grant covers:

- **One box.** A copy of the box, a box from a template of it, and a new box with the same name all start with no keys.
- **One service, on the hosts the box's kit listed when you gave it.** If a newer version of the kit wants the key sent to another host as well, it isn't sent there until you grant it again; `secret ls BOX` and the box's log say so. For a sign-in those hosts include the one that hands out its tokens. A box granted a key before Elpis kept sign-ins needs a new grant for the sign-in.
- **Until you take it away.** Granting applies when the box next starts. Revoking applies at the box's next request, even while it runs. A connection already upgraded to a WebSocket stays open until it closes.

Removing a key with `secret rm` leaves the grants, so the same boxes use the next key you store for that service.

Grants are kept in `credential-grants.json` in the box's folder. If that file can't be read the box gets no keys, and changes are refused until you fix or delete it.

Boxes made before grants existed have none: `run` asks when you next open them, and in the dashboard the box's log names each key it may not use yet.

## What happens

The box's kit describes, per service, which environment variable the agent reads and how a key goes on the wire (for example: on requests to `api.anthropic.com`, set `x-api-key: KEY`).

1. **Inside the box** the variable (such as `ANTHROPIC_API_KEY`) is set to the placeholder `proxy-managed`. The agent starts normally and sends that placeholder.
2. **At the network stack**, a connection to port 443 of a listed domain, for a service with a stored key that this box was granted, is intercepted instead of relayed. The stack completes TLS with the box using a certificate for that host signed by Elpis's CA, reads each HTTP/1.1 request, sets the kit's header to the real key, and sends the request over a new, fully verified TLS connection to the real server (public roots). Responses pass through as they are.
   A connection is taken when the box resolved a listed name to its address, and an address can be shared, so the stack also checks the box itself: the TLS server name it asks for and each request's `Host` header must be the credential's domain. If the box asks for another name at that address, the connection is relayed untouched, without a credential. A request naming another host, in its `Host` header or as a whole URL, goes through without the key. This is what stops a box from borrowing a key by using a shared address.
   A request that the server might read differently from Elpis (two lengths, a line break inside a header, and so on) ends the connection. Otherwise a box could have the key written into a body, and read it back from a service that stores bodies.
3. **A sign-in** works the same way, with two differences. The agent sends a placeholder as its bearer token (`Authorization: Bearer …`), and only there is it replaced by the real one. At the address where the provider hands out tokens, Elpis reads the request and the answer:
   - The answer to a sign-in or a refresh is held until it's complete. The tokens are kept on the host, and the box gets the answer with placeholders. If Elpis can't read the answer, the box gets an error and never the answer itself. An ID token keeps its contents, such as the account name, but loses its signature, so no server accepts it.
   - A refresh carries a placeholder, which is replaced by the real refresh token. If the tokens are still good for 10 minutes, because another box just refreshed them, Elpis answers the box itself. Boxes sharing a sign-in take turns, so none spends a refresh token that another is using.
   - Any other request there, including a refresh of a sign-in the box made for itself, goes through as it is.
4. **Everything else** — other domains, services without a key or a grant — is relayed untouched; Elpis can't see it.

To make the box trust the interception, at each start Elpis installs its CA certificate in the box's system trust store and sets `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE`. The CA is created once in `%USERPROFILE%\elpis\proxy\` (`ca.pem`, `ca.key.pem`).

## Requirements and limits

- The box must have networking (`--net`; `run` and the TUI always do).
- Only HTTPS to the kit's listed domains is handled, with HTTP/1.1 offered to the box.
- A program that pins certificates or ships its own trust store and ignores the system store and those variables will refuse the connection.
- Sign-ins are kept only for kits that describe them (an `oauth` block), and for providers that answer with JSON at the address the kit names. With any other agent, the sign-in lives in the box.

## Security notes

- **The key never enters the box**, but the box can *use* it: anything in the box can send requests to the listed domains and they'll be authenticated. Grant it only to boxes whose contents you would trust with that.
- **A sign-in can do more than a key.** A box can do whatever your plan's sign-in allows on the listed hosts. With some providers that may include reading account details or creating an API key, and the box would see that key. Allow a sign-in only where you would sign in yourself.
- **The sign-in itself happens in the box.** The one-time code the provider gives you passes through it. A hostile box could use the code itself, elsewhere, before the agent does.
- **Protect `proxy\ca.key.pem`.** Every box trusts this CA for the intercepted domains. The key is a file readable by your Windows account; anyone who obtains it could impersonate those domains to your boxes. Deleting the `proxy` folder makes Elpis generate a new CA on the next start.
- The CA is installed only inside boxes, never in the Windows trust store.
- **A key's scope is whatever the key itself allows**, so create keys with the least privilege you can.
- **Registry logins and Capsule signing keys are never given to a box**, though they are kept in the same store: a kit that names one as its service gets nothing, and it can't be granted.
- **Not yet done:** an encrypted or non-exportable CA key (it is a plain file); CA rotation; and HTTP/2 to the box.

See the [Security model](security.md).
