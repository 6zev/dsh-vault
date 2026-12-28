# dsh-vault

Secure Vault for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)
(dsh), modeled on Muse Secure Vault / OpenMinis Secure Vault: the user
stores secrets in a secure form, the agent only ever sees references
(`vault:<id>`) and metadata, and values are injected **server-side** —
into a shell command's environment (`vault_run`) or an HTTP header
(`vault_fetch`, host-bound) — after the user's approval. Tool output is
scrubbed of the exact value (and its URL-encoded / base64 forms).

## Install

```sh
dsh plugin --profile web add ~/workspace/dsh-vault   # local path
# then restart dsh
```

## How it works

- **Settings > Vault** — entry cards (kind chip, bound host, last used,
  use count), add/edit (blank value keeps the stored secret), delete,
  pending fill requests + use approvals, Protection toggles, audit list,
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
    — secret in env only, never argv; stdout/stderr scrubbed.
  - `vault_fetch {url, entry, authScheme: bearer|basic|header}` —
    host-bound header injection; first approved fetch binds an unbound
    entry; cross-host redirects never carry the credential (bound
    entries refuse them outright).
- **Approvals** — first use per conversation + entry + scope
  (`run`, `fetch:<host>`) needs approval through the host approval
  service (`ctx.approval`, fail-closed) when an agent is present; if no
  answerer is available the request lands in a pending queue decided in
  Settings/banner and the tool returns `pending_approval` with retry
  instructions. **Strict mode** asks on every use (approval grants that
  one use only). **Allow in shell** off refuses `vault_run` (fetch only).
- **Use-once** entries are deleted after their first completed use.
- **Subagent** sessions (`origin: subagent` / delegation depth > 0) are
  refused request + use.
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
  everything under a fresh keyfile key.
- `settings.json`, `pending.json` (no secrets), `audit.jsonl`.

**Honest limits.** This protects against vault-file / backup / log
leaks and against the model (or a prompt injection) reading values out
of chat, tool results or settings responses. It does **not** protect
against a compromised dsh host or process: a server has no hardware
keystore, so whoever can read the dsh process memory or both the
keyfile and `entries.json` can decrypt. Likewise a command the user
approves for `vault_run` can print its own environment — which is why
use is approval-gated, host-bound where a host is named, and
output-scrubbed, and why strict mode / allow-in-shell-off exist.
Placeholder substitution (`{{vault:name}}` inside the command string)
is deliberately **not** offered: it would put the value in the command
line (visible in `ps`) — use env injection.

Scrubbing covers exact values ≥ 6 chars plus URL-encoded and base64
forms registered at use time; a value transformed further (reversed,
split, hashed) is not caught.

## Config

Plugin config: `enabled` (default true), `maxOutputBytes` (default
65536). Protection toggles live in Settings > Vault and persist in
`settings.json` (strict mode default off, allow-in-shell default on).

## Development

```sh
npm test   # node --test
```

Verified on a real dsh rig (`@deepseek-ai/dsh@0.3.0-rc.4`): plugin
loads, tools execute through the host pipeline, routes answer authed.
Not yet verified in a real browser (banner/Settings rendering, host
approval dialog UX).
