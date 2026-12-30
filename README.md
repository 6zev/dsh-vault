# dsh-vault

Secure Vault for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)
(dsh), modeled on Muse Secure Vault / OpenMinis Secure Vault: the user
stores secrets in a secure form, the agent only ever sees references
(`vault:<id>`) and metadata, and values are injected **server-side** —
into a shell command's environment (`vault_run`) or an HTTP header
(`vault_fetch`, host-bound). Existing entries are used **without
asking** by default; the user is only prompted to fill an entry that
does not exist yet. Tool output is
scrubbed of the exact value and its common encoded forms (URL/form
encoding, base64 including wrapped, hex, JSON-escaped).

## Install

```sh
dsh plugin --profile web add github:6zev/dsh-vault
# or a local path: dsh plugin --profile web add ~/workspace/dsh-vault
# then restart dsh
```

## How it works

- **Settings > Vault** — entry cards (kind chip, bound host, last used,
  use count), add/edit (blank value keeps the stored secret), delete,
  pending fill requests + use approvals, Protection (approval mode +
  allow-in-shell), audit list,
  master-key rotation. There is **no reveal anywhere**: UI, routes and
  tools never return a value.
- **Pending banner** — fill requests and use approvals also surface in a
  `shell.overlay` banner, so the user does not have to open Settings.
- **Tools** (lossless-JSON wrapped):
  - `vault_list` — metadata + aliases only.
  - `vault_request {name, kind, purpose, host, useOnce}` — creates a
    pending request the user fills in the secure form; returns
    `pending_fill` or `ready`. The guide prompt forbids asking the user
    to paste secrets in chat.
  - `vault_run {command, env: {VAR: "vault:<id>"}, cwd, timeoutSeconds}`
    — secret in env only, never argv; stdout/stderr scrubbed. The
    shell gets a **minimal allowlisted environment** (`PATH`, `HOME`,
    `LANG`, `TERM`, `TMPDIR`, `USER`, … plus plugin-config `passEnv`
    names) — never the host's full `process.env`, so `DSH_VAULT_KEY`
    and provider API keys cannot leak through `env`; secret-looking
    names are refused even via `passEnv`. Timeout kills the whole
    process group.
  - `vault_fetch {url, entry, authScheme: bearer|basic|header}` —
    **origin-bound** header injection (scheme + host + port, always
    pinned; bare-host input normalizes to `https://host`, port 443);
    the first fetch binds an unbound entry to that origin (audited).
    Plaintext `http` is refused unless the entry is explicitly bound
    to an `http://host:port` origin. **SSRF boundary:** private /
    loopback / link-local destinations (including cloud metadata
    `169.254.169.254`, `.local`/`.internal` names, and IPv6 forms
    embedding a private IPv4 — mapped `[::ffff:7f00:1]`, translated,
    compatible, 6to4, NAT64 — plus ULA/link-local/Teredo prefixes)
    are refused
    unless the entry is bound to that exact origin — binding is the
    consent; an IPv4-mapped binding (`http://[::ffff:7f00:1]:8080`)
    canonicalizes to the embedded IPv4 origin
    (`http://127.0.0.1:8080`), so either spelling matches the other.
    The vault's own Settings routes are never a fetch
    target, and caller headers that would impersonate the Settings
    UI (`x-dsh-vault`, `Origin`, `Cookie`, `Host`, …) are stripped.
    Redirects that change origin (host, https→http downgrade, or
    port) never carry the credential — bound entries refuse them
    outright, private redirect targets are refused; 307/308 keep
    method+body. The response is streamed with a byte cap and a
    total deadline, not buffered whole.
- **Approval modes** (Settings > Vault > Protection, `/vault status`
  shows the current one):
  - **Never ask** (`never`, **default**) — an existing entry is used
    immediately, no approval dialog, no pending approval. The only
    prompt is the fill form when the entry does not exist yet
    (`vault_request`); `vault_run`/`vault_fetch` naming a missing
    entry fail with a not-found error telling the agent to
    `vault_request` it. This matches Muse / OpenMinis Secure Vault.
  - **Ask first use per session** (`first-use`) — first use per
    conversation + entry + scope (`run`, `fetch:<origin>`) needs
    approval through the host approval service (`ctx.approval`,
    fail-closed) when an agent is present; if no answerer is
    available the request lands in a pending queue decided in
    Settings/banner and the tool returns `pending_approval`.
  - **Ask every use** (`strict`) — approval on every use, granting
    that one use only. A strict one-shot is bound to the exact batch
    of entries+scopes it was approved for and claimed atomically by
    the retry of that batch: a parallel different call cannot spend
    it while a sibling approval is outstanding (it asks for its own).
  Boundaries that are not approval stay enforced in every mode,
  including `never`: origin-binding mismatch is refused,
  origin-changing redirects never carry the credential, **Allow in shell** off
  refuses `vault_run` (fetch only), use-once entries are deleted
  after use, subagent sessions are blocked, output is scrubbed, and
  every use is written to the audit ledger with its approval mode.
  The first fetch still auto-binds an unbound entry to that origin in
  `never` mode (audited as `host_bound`); pre-bind the origin in
  Settings if you want that pinned before any use.
  **Upgrading to 0.2.2:** bare-host bindings now pin port 443 (0.2.1
  allowed any https port) — re-bind with an explicit port
  (`https://api.example.com:8443`) if the API lives on one. Unbound
  loopback/private fetch is refused (SSRF boundary): bind loopback
  APIs explicitly (`http://127.0.0.1:<port>`) in Settings or via
  `vault_request` host. A bare-host binding stored by ≤0.2.0 (e.g.
  auto-bound `127.0.0.1`) is read as https-only.
  **Upgrading from 0.1.x:** a legacy `strictMode: true` migrates to
  `strict`; anything else becomes `never` — note this is a behavior
  change from 0.1.x's ask-first-use default. Tighten it any time in
  Settings > Vault > Protection.
- **Use-once** entries are claimed atomically (a concurrent second
  use is refused) and deleted once the credential is dispatched —
  including when the fetch then fails or a redirect is refused; a
  shell command that never spawned does not consume the entry.
  Pending approvals expire after 24h, fill requests after 7 days.
- **Subagent** sessions (`origin: subagent` / delegation depth > 0) are
  refused list + request + use.
- **Commands**: `/vault status|list|pending|rotate`.
- **Audit ledger** `$DSH_HOME/vault/audit.jsonl` — request/create/use/
  approve/deny/delete/rotate with entry id, scope, session, timestamp.
  Never values.

Entry kinds: `api_key`, `token`, `password`, `username_password`,
`custom`. Names are free-form and unique (case-insensitive); tools
resolve exact name/id/ref, name without its parenthetical suffix, or a
unique fragment — ambiguous matches are refused with candidates listed.

## Storage & threat model

`$DSH_HOME/vault/` (dir `0700`, files `0600`):

- `entries.json` — metadata + AES-256-GCM sealed values (per-entry IV,
  AAD = entry id + kind, so a sealed blob cannot be transplanted).
- Master key: `DSH_VAULT_KEY` env (base64/hex, 32 bytes) if set, else a
  generated `master.key` keyfile (`0600`). `/vault rotate` re-encrypts
  everything under a fresh keyfile key — **refused while
  `DSH_VAULT_KEY` is set** (the env key would override the rotated
  keyfile on restart and orphan every entry; unset it first or rotate
  the env value yourself). Rotate is crash-atomic (journal + staged
  `*.new` files): a crash mid-rotate leaves the vault fully old or
  fully new, recovered on next load. The pre-rotate `*.bak` pair
  exists only inside that journal window and is shredded (overwrite
  + unlink) as soon as the rotate commits or recovers — a legacy
  `.bak` pair from ≤0.2.1 is shredded on first load.
- Settings routes require the plugin enabled, an `x-dsh-vault: 1`
  header and same-origin evidence on **every** route (state
  included), since plugin routes are not behind the host token gate
  in every version. Evidence is proxy-aware and method-aware
  (0.2.5, header-shape hardening 0.2.6): a canonical serialized
  `Origin` (`scheme://host[:port]` only — no userinfo/path/query/
  fragment) matching `Host`, with default-port normalization
  scheme-aware (a bare authority means the Origin scheme's default
  port, so `http://host:443` ≠ `Host: host`); forwarded headers
  then not consulted, so a malformed one cannot veto. Duplicate
  headers are joined as Node joins them (never first-value wins),
  duplicate `Forwarded host=` in one element is malformed, and
  legit trailing-comma/trailing-dot/IDN/IPv6 spellings are
  canonicalized. Or — behind a reverse proxy, where `Origin`
  carries the public domain and `Host` the internal one — `Origin`
  matching the **last** `X-Forwarded-Host` / `Forwarded host=`
  value corroborated by `sec-fetch-site: same-origin` only
  (`same-site`/`none` never corroborate forwarded; an appending
  proxy puts the client-supplied value first). Browsers omit
  `Origin` on same-origin GET, so absent `Origin` is accepted with
  `sec-fetch-site: same-origin`, plus `none` for GET only — mutate
  POSTs need Origin matching Host/forwarded or `same-origin`
  metadata. `sec-fetch-site` is allowlisted (`cross-site`,
  `same-site`, duplicate/garbage values reject), malformed or
  conflicting forwarded hosts reject when consulted, and a caller
  with neither `Origin` nor fetch metadata (curl/LAN) is rejected.
  Have the proxy **overwrite** (not append-trust)
  `X-Forwarded-Host` and `Forwarded`. Residual: a LAN attacker who
  can set headers freely (including spoofed forwarded/fetch-metadata
  headers) is equivalent to UI access, and a DNS-rebinding page is
  same-origin to itself — keep dsh behind its own auth/proxy.
  Guard rejections are logged (pathname only, deduped for a
  minute) with reason + evidence headers, and the Settings page
  shows the real status/error on load failure.
  Note the dsh host's own request fence runs first and requires an
  attached `Origin` to name the `Host` authority (it ignores
  forwarded headers): behind a reverse proxy, pass the public
  `Host` through and list it in the host's `trustedHosts`, or every
  dsh API route — not just vault — answers 403 `forbidden`.
- `settings.json`, `pending.json` (no secrets), `audit.jsonl`.

**Honest limits.** This protects against vault-file / backup / log
leaks and against the model (or a prompt injection) reading values out
of chat, tool results or settings responses. It does **not** protect
against a compromised dsh host or process: a server has no hardware
keystore, so whoever can read the dsh process memory or both the
keyfile and `entries.json` can decrypt. Likewise a command run via
`vault_run` can exfiltrate its own environment (scrubbing only stops
the value reaching the model/output, not a network call the command
itself makes) — in the default never-ask mode the agent can run such
a command with an existing entry without prompting you. That is the
convenience/security tradeoff of `never`: switch to `first-use` or
`strict`, turn Allow in shell off (fetch-only, host-bound), or bind
hosts, if you want a prompt or a narrower surface. The SSRF boundary
checks literal private/loopback destinations and local naming
suffixes; a public DNS name that resolves (or rebinds) to a private
address is not detected — there is no DNS lookup on the fetch path,
so bind origins you trust and keep dsh itself behind auth.
Placeholder substitution (`{{vault:name}}` inside the command string)
is deliberately **not** offered: it would put the value in the command
line (visible in `ps`) — use env injection.

Scrubbing covers exact values of any length plus, for secrets of at
least 8 bytes, derived forms a command commonly emits: hex
(lower/upper), base64 wrapped at 76/64 columns or any width
(whitespace-insensitive) and unpadded, form-encoding (`+` for
space), lowercase percent-encoding, percent-encode-every-byte, and
JSON-escaped (`\"`, `\\`, `\uXXXX`) forms — registered per use
(usernames are metadata and are not masked); the master key and
secret-looking host env values are also registered as
defense-in-depth. Derived forms are not registered for secrets
under 8 bytes (their hex/base64 look like common strings), though
the exact value still masks at any length. A secret prefix left at
the byte-cap cut of truncated output is masked too. A very short
secret may mask coincidental output. A value transformed further
(reversed, split with other characters, hashed, encrypted) is not
caught.

**Known limitation (approval scope).** In `first-use`/`strict`
modes an approval binds to entry + scope (`run`, `fetch:<origin>`),
not to the exact command, method or path: the dialog/banner shows
the entry and scope, so approving one command and then retrying a
different command with the same entries (or a different method/path
on the same origin) spends the same approval. Binding approvals to
the concrete action is a separate UX round, not yet implemented —
until then do not treat strict/first-use as the only barrier
against a prompt-injected agent; fetch-only (Allow in shell off)
with pre-bound origins is the narrower surface.

## Config

Plugin config: `enabled` (default true), `maxOutputBytes` (default
65536), `passEnv` (default `[]`: extra env names `vault_run` may
inherit; secret-looking names always refused). Protection settings
live in Settings > Vault and persist in
`settings.json` (`approvalMode` default `never`, allow-in-shell
default on).

## Development

```sh
npm test   # node --test
```

Verified on a real dsh rig (`@deepseek-ai/dsh@0.3.0-rc.4`): plugin
loads, tools execute through the host pipeline, routes answer authed.
Not yet verified in a real browser (banner/Settings rendering, host
approval dialog UX).
