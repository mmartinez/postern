# Security model

## Proxy identity boundary

Client authentication is opt-in. Both generated configurations and omitted
`proxy.client_auth` keep it off for compatibility; that mode provides no
authenticated-agent guarantee. Set `required` explicitly and restart to activate
the identity boundary below.

Agent proxy keys grant agent identity, never operator access or vault credentials.
Only `agents[].key_sha256` and hash-only enrollment artifacts may persist identity
verifiers: this is the narrow exception to the ban on credential hashes in files.
No keys or verifier fingerprints belong in logs, diagnostics or telemetry. Protect
configuration/backups: restoring a stale verifier re-enables that key for new
sessions, although previously revoked incarnation handles remain invalid.

The selected launcher recipient holds its key in its process environment. Other
processes able to inspect that environment can impersonate it. Loss of the process
and key requires rotation/re-enrollment; there is no export/recovery command.
Recipients must protect their environment and output. Enrollment artifacts are
owner-only and contain no usable proxy key.

Destination TLS does not protect plaintext CONNECT credentials. Network clients
must use TLS to the proxy, or explicitly declare a protected path backed by
operator-controlled encryption/peer isolation such as SSH forwarding or WireGuard.
A private subnet/shared container network is insufficient. There is no automatic
TLS downgrade. Loopback alone does not isolate processes able to read keys.

Revocation force-closes busy streams, uploads, upgrades, approvals and opaque
relays, including upstream sockets. EOF/reset and truncated responses are possible;
upstream effects cannot be undone or automatically replayed. Passthrough enforces
connection identity/revocation, not inspection of encrypted tool calls. Deployment
egress containment is required to prevent direct bypass. Failure throttling does
not promise availability under arbitrary connection floods.

Postern brokers credentials, so it is built to be paranoid about leakage. This
document describes what postern guarantees, what it logs, the threats it does
and does not defend against, and how it handles keys.

## Fail-closed

Once a request matches a rule, postern must never let it reach the upstream
without the injected credential. Any error in the resolve-or-inject path —
a missing token, a vendor outage, a malformed reference, or a panic inside the
broker hook — results in a generic `502 Bad Gateway` to the agent, and the
upstream is **not contacted**. The error body returned to the client is one
generic constant ("postern: bad gateway") for every failure, so the agent
cannot tell a missing token from a network blip from a misconfigured rule. One
documented exception follows below: an already-cached value keeps serving while
refreshes fail.
Connection-level
failures — a tunnel that cannot dial, or a mid-tunnel copy error — return the
same generic `502` body rather than the underlying error text, so a hostile
agent cannot use postern's errors to probe internal network topology.

This is an enforced invariant, not a convention: integration tests assert that
on a resolver error the upstream-side request counter stays at zero.

Config ambiguity fails closed too: an unqualified secret reference whose
scheme two credstores could serve is rejected at `postern config validate`
rather than resolved from an arbitrary store.

Approval prompts fail closed the same way. For a rule with an `approval`
block, a denial, a dismissed dialog, a timeout, a cooldown refusal, an
unavailable dialog (no backend, which includes a macOS build without cgo; no
polkit authentication agent or policy on Linux; no usable authentication
method on macOS; or too many waiting requests), and an approval for a client
that has already disconnected all return the same `502`. The resolver and the
upstream are never called; tests assert both counters stay at zero.

An approval with a positive `ttl` is a grant, and a grant is scoped by the
rule, not by the request the dialog showed first. Until it expires it covers
every request the rule allows for that key: the route's agent, or every
client of a rule without `routes`. An agent that turns hostile inside the
window can use the credential for anything the rule's `host`, `paths`, and
`methods` allow, without another prompt. Grants live in memory only; a
restart or a hot reload clears them.

`approval.methods` narrows which requests prompt at all. A request whose
method it does not list injects without a prompt, exactly as on a rule with
no `approval` block, so list every method that can change state. A request
carrying `X-HTTP-Method-Override`, `X-HTTP-Method`, or `X-Method-Override`
always prompts, since some upstreams honour those headers in place of the
method. An upstream that takes the method from a query or form parameter,
such as `_method`, can still be driven past the list; leave
`approval.methods` unset on rules for such upstreams.

## Credential caching and revocation window

Resolved credentials are cached in memory and refreshed in the background so the
request path does not call the vault on every request (see
[configuration.md](configuration.md#proxycache)). This has a security
consequence worth stating explicitly: **serve-stale extends how long a revoked
credential can keep being injected.** If a credential is revoked or rotated at
the vault while the vault is simultaneously unreachable for refreshes
(rate-limit, outage), postern keeps serving the last-known-good value for up to
`proxy.cache.max_stale` (default 24h) before it fails closed. A credential that
was **never** successfully resolved is never served — only a previously-good
value is served stale.

The trade-off is deliberate: it is what keeps a transient vault hiccup from
turning into a 502 storm. `max_stale` is the knob that bounds the exposure
window. Revocation-sensitive deployments should lower it; setting
`max_stale == ttl` disables stale-serving entirely (the cache then fails closed
as soon as a value is past `ttl` and a refresh has failed). One-time-password
references are never cached, regardless of these settings.

The cache does not bypass approval. The approval check runs before the
resolver, so a warm cache still prompts for every request to a rule with an
`approval` block that no live grant covers.

## What is logged, and what is never logged

Logging is structured (`log/slog`, text or JSON). Postern emits a per-request
summary (method, host, status) plus, at higher verbosity, the per-stage
`proxy request` / `broker injected` / `proxy response` lines.

Never written to any log, stdout, stderr, file, or test fixture:

- A resolved credential value.
- A fingerprint or hash of a credential value.
- The contents of credential-bearing request headers. `Authorization`,
  `Cookie`, `Set-Cookie`, and token-bearing vendor headers (`x-api-key`,
  `x-amz-security-token`, and the `*-key` / `*-token` / `*-secret` families) are
  redacted from request logging.

When a token must be referenced in human-facing output, it is masked to a
`first4…last4` form via a dedicated helper, never shown in full.

Each approval decision logs one `broker approval` line with `outcome`
(`approved`, `denied`, `dismissed`, `timeout`, `cooldown`, `unavailable`, or
`canceled`), `host`, `rule`, `route`, and `method`. Each request waiting on a
shared grant prompt logs its own line; a request that passes under a live
grant logs none. Each dialog also logs one `broker approval dialog` line with
the user's answer as `outcome`, `rule`, and `route`, so a grant is on record
even when no request was left waiting for it. Neither line carries the
credential, a fingerprint of it, or a route token.

## Threat model

**Defended:**

- *Credential theft from the agent.* The agent never holds the real secret by
  construction, so prompt injection or a compromised dependency in the agent has
  nothing to exfiltrate beyond placeholders. An upstream that **reflects** the
  injected credential back in its response is scrubbed: response headers,
  trailers, and the body are stripped of it on the way back, controlled by
  `proxy.scrub_responses` (on by default). A body postern cannot inspect — one
  an upstream left compressed in an encoding the transport did not decode —
  fails closed with a `502` instead of being forwarded. What is left is the
  caveat below: a WebSocket tunnel to a brokered host is relayed
  without inspection. This still requires **correctly-scoped rules** and a
  **process/uid boundary** between the agent and postern. Rule-level `paths` /
  `methods` scoping makes that first caveat enforceable instead of aspirational:
  a rule can shrink its own blast radius from the whole host to exactly the
  endpoints it exists for, with everything else refused before the resolver
  runs.
- *Accidental credential logging.* Redaction and the no-secret-in-logs rule
  reduce the chance a credential lands in a log aggregator.
- *Silent auth bypass.* Fail-closed means a broker failure cannot degrade into
  an unauthenticated upstream call.

**Not defended (out of scope):**

- *A compromised postern process.* Postern holds live credentials in memory by
  design; an attacker with code execution in the postern process, or who can
  read its memory, can obtain them. Run it as the same trust principal as the
  credentials it brokers.
- *A stolen CA private key.* Anyone who can read `~/.postern/ca.key` can mint
  certificates the agent will trust. Protect it like any private key.
- *A malicious upstream or DNS hijack.* Postern validates upstream TLS, but it
  does not pin upstream certificates.
- *Credential delivery under an over-broad wildcard rule.* A `*.` rule injects
  the credential into **every** matching host, including ones the agent or an
  attacker can stand up. On a multi-tenant or shared-suffix domain
  (`*.s3.amazonaws.com`, `*.blob.core.windows.net`, …) a prompt-injected agent
  can request its own tenant under that suffix and have the credential
  delivered there over verified TLS — the provider's own wildcard certificate
  makes the handshake succeed. Use literal hosts; reserve wildcards for
  single-tenant domains you control. Postern cannot tell a single-tenant
  wildcard from a multi-tenant one, so this is the operator's responsibility.
- *Egress control.* Postern is a credential broker, not a firewall. Its
  `on_no_match: block` policy denies proxied requests that match no rule, but it
  governs only traffic routed through the proxy. See the note on `on_no_match`
  below.
- *Other processes running as the same user.* Approval prompts are a check
  on what the agent asks postern to do, not a boundary against code running as
  your user: such code can read postern's memory or drive the dialog itself.
  Keep the agent under a separate uid.
- *Other processes reading the OS secret store.* A `keychain` credstore keeps
  its values in the OS secret store, which the desktop session unlocks for
  every process of that user. On Linux, any process running as your user can
  read an unlocked Secret Service collection without a prompt (`secret-tool`
  does). On macOS each item trusts only the postern binary that stored it, so
  other programs are expected to get a Keychain prompt (not verified on
  macOS). Run the agent under a separate uid so it cannot read the store
  directly.
- *Prompt fatigue.* A prompt on every request trains the user to approve
  without reading. Put `approval` on rules that write or hold high-impact
  secrets, narrow them with `paths` and `methods`, and give them a short
  non-zero `ttl`, rather than putting approval on read traffic.
- *Local polkit rules.* polkit rules files (`/etc/polkit-1/rules.d`) are
  evaluated before the action's defaults. A rule that returns `YES` for
  `dev.postern.authorize-secret`, or for every action, approves each request
  without a dialog. Check `pkcheck --action-id dev.postern.authorize-secret
  --process $$` from a terminal: exit code 2 (interaction needed) means the
  dialog will show.
- *Login lockout.* Where `pam_faillock` is in the PAM stack, every polkit
  dialog that ends without an approval, by Cancel or by timeout, counts as a
  failed login. Three within 15 minutes lock the account for 10 minutes by
  default, for `sudo` and the login screen too. An agent that keeps triggering
  prompts could cause that, so postern stops opening dialogs after two such
  dialogs within 15 minutes (see the refusal budget in
  [configuration.md](configuration.md)). The budget cannot see every failure
  in that count: a mistyped `sudo` password, a mistyped password retried
  inside one dialog, which some polkit agents allow, and dialogs from before
  a postern restart all count too.

## Key and token handling

**Local CA.** `postern ca install` generates a CA at `~/.postern/ca.{pem,key}`
(`0600` files under a `0700` directory). On Linux it also writes a copy to
`~/.local/share/ca-certificates/postern.crt`, but the trust tools of Debian,
Ubuntu, Fedora, and Arch read only system directories, so that copy trusts
nothing on its own. Clients that honor `SSL_CERT_FILE`, which `postern
bootstrap` sets, need nothing more. For clients that ignore it, add the CA to
the system store yourself:

| Distribution | Add | Remove |
|---|---|---|
| Debian, Ubuntu | `sudo install -m 0644 ~/.postern/ca.pem /usr/local/share/ca-certificates/postern.crt && sudo update-ca-certificates` | `sudo rm /usr/local/share/ca-certificates/postern.crt && sudo update-ca-certificates --fresh` |
| Fedora, RHEL | `sudo install -m 0644 ~/.postern/ca.pem /etc/pki/ca-trust/source/anchors/postern.pem && sudo update-ca-trust extract` | `sudo rm /etc/pki/ca-trust/source/anchors/postern.pem && sudo update-ca-trust extract` |
| Arch | `sudo trust anchor --store ~/.postern/ca.pem` | `sudo trust anchor --remove ~/.postern/ca.pem` |

`ca.pem` is `0600`, so `install -m 0644` gives the system copy the mode other
users need to read it. `postern ca uninstall` does not undo these steps, and
the Arch removal reads `~/.postern/ca.pem`: remove the system copy before
`postern ca uninstall --purge` deletes that file. The system store makes every
program on the machine trust the CA, so a leaked `ca.key` could impersonate
any site to all of them; `SSL_CERT_FILE` limits that trust to the agent's
shell.

On macOS, `postern ca install` instead anchors the certificate at
`~/.postern/trust/ca.pem` and records a **user-domain** trust setting in your
login keychain via `/usr/bin/security add-trusted-cert`: per-user, not
system-wide, which is why no `sudo` is required (the authorization prompt the
command triggers is expected). System-wide (admin-domain) trust is a deliberate
follow-up, not current behavior. `postern ca uninstall [--purge]` reverses it:
on macOS that revokes the user-domain trust settings of every Postern CA
certificate the login keychain reports (`security remove-trusted-cert`) and
removes the anchor PEM; the keychain entries themselves deliberately stay,
since a self-signed root without explicit trust settings is untrusted by
macOS anyway. On either platform, `--purge` additionally deletes the CA files
themselves (`~/.postern/ca.pem` and `ca.key`).
The CA private key never leaves the machine and is used only to mint
short-lived per-host leaf certificates at request time.

**`SSL_CERT_FILE` and GUI clients.** `postern bootstrap` prints an
`SSL_CERT_FILE` export unconditionally. On macOS that variable is honored by Go
programs and OpenSSL-linked CLIs (such as `curl`), but GUI apps and browsers
ignore it: an agent that is a browser or other GUI client needs the keychain
trust installed by `postern ca install` instead.

**Node-based agents.** By default Node ignores both variables `postern
bootstrap` prints. Its built-in `fetch`, `http`, and `https` honor
`HTTPS_PROXY` only when `NODE_USE_ENV_PROXY=1` is set (or `--use-env-proxy` is
passed), which needs Node 22.21.0 or 24.5.0 and later; on older Node the client
must configure a proxy agent itself. Node reads `SSL_CERT_FILE` only with
`--use-openssl-ca` (or `--use-system-ca` outside macOS and Windows), so point
`NODE_EXTRA_CA_CERTS` at the CA instead:

```sh
export NODE_USE_ENV_PROXY=1
export NODE_EXTRA_CA_CERTS="$HOME/.postern/ca.pem"
```

A client that passes its own agent or `ca` option ignores these variables, and
some agent CLIs read a proxy setting of their own. Check that each client
reaches postern: at `--log-level info` (the default) or `debug`, every brokered
request logs `broker injected host=<host>`; `quiet` hides that line. A client
that skips the proxy calls the upstream directly with whatever key it holds, so
the call fails instead of being brokered.

**Service-account token.** Postern obtains the credential vendor's
service-account token through a resolution chain. With `source: auto` it tries,
in order: a token file, an environment variable, then the OS keychain. The
keychain-backed store uses the platform secret service; for headless or
container deployments, prefer a `0600` token file (e.g. mounted at
`/run/secrets/...`) or an environment variable.

Never pass a service-account token on a command line — it would be visible in
the process table. Use a file or environment variable.

An environment-variable token lives in postern's process environment for the
process lifetime and is readable via `/proc/<pid>/environ` by anything running
as the **same uid**. That is the "read its memory" threat above, but a `0600`
token file shrinks the exposure (the value is not in the env block). For any
deployment where the agent and postern might share a uid — including the
local-dev quick start — prefer `source: file`, and run postern as a separate
principal from the agent when you can.

**Validation at boot.** Each configured credstore validates its token with a
cheap read-only ping before the proxy binds its listeners (a `keychain`
credstore instead checks that a native OS secret store answers). A bad token
fails the process at startup rather than surfacing as a `502` on the first
brokered request. Boot proves validity once; when `proxy.admin_listen` is
configured, the `/healthz` endpoint re-exposes the last-known validation result
(and refreshes it asynchronously on scrape) so drift after boot is observable
without log scraping.

### Admin health endpoint

The optional `proxy.admin_listen` starts a second, loopback-only listener
serving `GET /healthz`. Loopback-only is enforced twice over: config
validation rejects any non-loopback address (hostnames included) with a
line-numbered error before the server can start.

The endpoint reports service posture only: overall status (`ok`/`degraded`,
rendered as `200`/`503` so probes fail closed), the ruleset version, and each
credstore's name with its last validation result. It never returns credential
values, tokens, secret references, or raw provider errors; nothing about a
request or its credentials is logged on this path either.

## Egress containment with `on_no_match`

`proxy.on_no_match` controls what happens to a `CONNECT` whose host matches no
broker rule:

- `passthrough` (the default) tunnels the connection untouched — postern does
  not terminate TLS for it. The agent reaches the real upstream with the real
  certificate, and clients only need to trust the postern CA for hosts that are
  actually brokered.
- `block` rejects the `CONNECT` with a `502` and never contacts the upstream —
  an allowlist-only egress policy for traffic flowing through the proxy.

With zero rules at startup, none of this applies: postern starts brokerless,
intercepts every `CONNECT`, and applies neither policy. Adding the first rule
requires a restart.

`block` governs only requests that reach the proxy. It is not a substitute for a
network-level egress policy: anything that bypasses the proxy (raw sockets,
misconfigured `HTTPS_PROXY`, non-HTTP protocols) is unaffected. Use a firewall
when you need to contain egress the process cannot route around.

## Selective interception

Postern terminates TLS only for hosts that match a broker rule; everything else
is tunneled byte-for-byte (or rejected under `block`). This shrinks the blast
radius — postern decrypts only what it brokers — and lets protocol upgrades
(e.g. WebSockets) and TLS-fingerprinting upstreams work end to end for
non-brokered hosts, since those connections carry the agent's own handshake to
the real server. Two boundaries follow from this:

- **The interception decision uses the outer `CONNECT` host (the SNI/authority
  the agent dials), not an inner request header.** A request that reaches a
  brokered host by fronting it behind a different, non-brokered `CONNECT` host
  would be tunneled, not brokered. This matters only under deliberate
  domain-fronting; for the intended use (an agent dialing an API directly) the
  `CONNECT` host and the request host are the same.
- **Brokered hosts that also need a WebSocket upgrade are still MITM'd**, and
  that upgrade path is not yet handled. Selective interception fixes upgrades
  for non-brokered hosts only. Any other upgrade, such as `h2c`, is dropped and
  the request goes upstream as ordinary HTTP, because a raw tunnel would skip
  response scrubbing.
