# Credentials: API keys and sign-ins

Agents need credentials, but a credential inside a sandbox can be read and sent anywhere by whatever runs there. Elpis keeps them on the host and adds them to the box's requests on the way out. It handles two kinds:

- **API keys**, which you store with `secret set`.
- **Subscription sign-ins** (OAuth, such as a Claude or ChatGPT plan), which you make once inside a box. Elpis keeps the tokens.

## API keys

```bash
elpis-run.exe secret set anthropic
```

Type the key at the hidden prompt, or pipe it on stdin. Then start (or restart) the box; keys apply to boxes started after they're set.

| Command | Does |
|---|---|
| `secret set SERVICE` | Store or replace the key for a kit service: `anthropic`, `openai`, `github`, `google`, `groq`, `openrouter`, `xai`, … |
| `secret ls` | List stored keys and sign-ins |
| `secret rm SERVICE` | Remove a key |

Inside the box the agent's key variable (such as `ANTHROPIC_API_KEY`) holds the placeholder `proxy-managed`, or the kit configures the agent to send that placeholder another way. On the way out, the proxy sets the kit's header (such as `x-api-key`) to the real key.

## Subscription sign-ins

Kits whose agent supports a subscription (Claude Code, OpenCode with ChatGPT, pi, …) describe its sign-in: the provider's token endpoint, where the token is used, and the agent's credential file. To use one:

1. Start the agent in a box and sign in the way it normally does (for Claude Code, `/login`). The sign-in completes in your browser as usual.
2. As the provider's answer passes through the proxy, Elpis **keeps the real tokens on the host** and gives the agent placeholders in their place. The agent saves the placeholders and carries on, signed in.
3. Every box made from a kit for that service now **starts signed in**. At start, Elpis writes the agent's credential file with the placeholders and the real expiry time.

| Command | Does |
|---|---|
| `secret ls` | Shows `SERVICE  signed in, token valid for N min` |
| `secret logout SERVICE` | Forget the sign-in (boxes that are running keep working until the token expires) |

**An API key wins.** If a service has both an API key and a sign-in, boxes use the key and no credential file is written.

How the tokens are handled:

- **Use.** When a request to one of the service's hosts carries the access placeholder in a header (`Authorization: Bearer …`), the proxy swaps in the real token.
- **Refresh.** When the agent refreshes, the proxy puts the real refresh token in the request, stores the new tokens from the answer and masks them again. If the stored token is still valid for more than 10 minutes, the proxy answers the refresh itself. That way, boxes that share one sign-in don't use up each other's single-use refresh tokens.
- **Other fields** in the provider's answer, such as an OpenID `id_token` (identity, not access), reach the agent unchanged.

Sign-ins are stored as `elpis/SERVICE.oauth` in Windows Credential Manager.

Kits that configure their agent differently per mode read `SBX_CRED_<SERVICE>_MODE` (`apikey`, `oauth` or `none`), which Elpis sets in each box. A kit's install steps run on the first boot only, so after switching a box between an API key and a sign-in, create a new box (or copy it) to re-run them.

## How the interception works

A connection to port 443 of a host the kit lists, for a service with a key or a sign-in block, is intercepted instead of relayed:

1. The stack completes TLS with the box using a certificate for that host, signed by Elpis's CA.
2. It reads each HTTP/1.1 request and rewrites what's described above.
3. It sends the request over a new, fully verified TLS connection to the real server (public roots).

Responses pass through untouched, except token-endpoint answers. Everything else (other domains, other services) is relayed without being read.

So that the box trusts the interception, Elpis installs its CA certificate in the box's trust store at each start, and sets `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE`. The CA is created once in `%USERPROFILE%\elpis\proxy\` (`ca.pem`, `ca.key.pem`).

## Requirements and limits

- The box must have networking (`--net`; `run`, the TUI and the GUI always do).
- Only HTTPS to the kit's listed hosts is handled, and the box is offered HTTP/1.1.
- A program that pins certificates, or uses its own trust store and ignores the system store and those variables, will refuse the connection.
- **Sign-in is captured, not imported.** A sign-in made outside Elpis (for example Claude Code on Windows) isn't picked up; sign in once inside a box.
- A token request sent with a chunked body can't have its refresh token swapped. Its answer is still captured.

## Security notes

- **Credentials never enter the box**, but the box can *use* them: anything in it can send requests to the listed hosts, and they'll be authenticated. Treat a stored key or sign-in as available to every box whose kit lists that service.
- **During the first sign-in**, the authorization code passes through the box (in the browser redirect or pasted by you), as it would without Elpis. The tokens it's exchanged for don't stay in the box.
- **Protect `proxy\ca.key.pem`.** Every box trusts this CA for the intercepted hosts. The key is a file readable by your Windows account; anyone who obtains it could impersonate those hosts to your boxes. Deleting the `proxy` folder makes Elpis generate a new CA on the next start.
- The CA is installed only inside boxes, never in the Windows trust store.

See the [Security model](security.md).
