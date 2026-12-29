// dsh-vault — Secure Vault for dsh, modeled on Muse Secure Vault /
// OpenMinis Secure Vault: the user stores secrets in a secure form, the
// model only ever sees references (vault:<id>), values are injected
// server-side into shell env / fetch headers, and tool
// output is scrubbed of the exact value. See README for the threat
// model and its honest limits on a server host.
import z from '@deepseek-ai/schemastery';
import { VaultStore, publicEntry } from './store.js';
import { VaultService } from './vault.js';
import { createVaultRoutes } from './routes.js';
import { toLosslessJson } from './json.js';

export const name = 'dsh-vault';
export const inject = ['tools', 'commands'];

export const Config = z.object({
  enabled: z.boolean().default(true).volatile(),
  maxOutputBytes: z.number().step(1024).min(1024).max(4194304).default(65536).volatile(),
  // Extra env names vault_run may inherit (secret-looking names are
  // always refused). Default: minimal allowlist only.
  passEnv: z.array(z.string()).default([]).volatile(),
});

const GUIDE = [
  'Secure Vault (dsh-vault): secrets live in the vault; you only ever see references (vault:<id>) and metadata, never values.',
  'NEVER ask the user to paste a secret, API key, token or password in chat. Check vault_list first: an existing entry is used directly, without asking the user (default never-ask mode). Only when the credential is missing, call vault_request {name, kind, purpose, host} and tell the user to fill it in Settings > Vault (or the vault banner); then confirm with vault_list / vault_request again before use.',
  'To use a secret in a shell command: vault_run {command, env: {VAR_NAME: "vault:<id> or entry name"}} — the value is injected as an environment variable server-side; reference it as $VAR_NAME in the command, never try to print it (output is scrubbed anyway).',
  'To call an API: vault_fetch {url, entry, authScheme} — the credential is sent as a header only to the entry\'s bound origin (scheme+host+port, bare host means https:443); plaintext http is refused unless the entry is explicitly bound to an http origin; private/loopback destinations are refused unless the entry is bound to that exact origin; the first fetch binds an unbound entry to that origin.',
  'Approval mode is user-configured (Settings > Vault > Protection): "never" (default) uses existing entries without asking; "first-use" asks on first use per conversation; "strict" asks every use. If a tool returns status "pending_approval" or "pending_fill", tell the user what to approve/fill in Settings > Vault, then retry the exact same call. Never work around a denial.',
  'Use-once entries are deleted after their first use. Vault use is blocked in subagent sessions.',
].join('\n');

const textOutput = {
  schema: { type: 'object' },
  render(args, value) {
    return [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }];
  },
};

export function createRuntime(pluginConfig = {}, env = process.env, deps = {}) {
  const config = { enabled: pluginConfig.enabled !== false, maxOutputBytes: pluginConfig.maxOutputBytes ?? 65536, passEnv: pluginConfig.passEnv ?? [], dshHome: pluginConfig.dshHome };
  const store = new VaultStore(config, env);
  const service = new VaultService({
    store, config, logger: deps.logger, approvalProvider: deps.approvalProvider,
  });
  return { config, store, service };
}

export function apply(ctx, pluginConfig) {
  const logger = ctx.logger;
  const optionalService = (serviceName) => {
    try {
      return typeof ctx.get === 'function' ? ctx.get(serviceName) : ctx[serviceName];
    } catch {
      return undefined;
    }
  };
  const deps = { logger, approvalProvider: () => optionalService('approval') };
  const rt = createRuntime(pluginConfig ?? {}, process.env, deps);
  const adoptProfile = (profile) => {
    if (profile?.home && !pluginConfig?.dshHome && !process.env.DSH_HOME) {
      Object.assign(rt, createRuntime({ ...pluginConfig, dshHome: profile.home }, process.env, deps));
    }
  };
  adoptProfile(optionalService('profileContext'));
  const store = new Proxy({}, { get: (_, k) => rt.store[k]?.bind?.(rt.store) ?? rt.store[k] });
  const service = new Proxy({}, { get: (_, k) => rt.service[k]?.bind?.(rt.service) ?? rt.service[k] });
  const config = new Proxy({}, { get: (_, k) => rt.config[k] });
  const assertEnabled = () => {
    if (!config.enabled) throw new Error('dsh-vault is disabled in plugin config');
  };
  const registerTool = (tool) => ctx.tools.register({
    ...tool,
    execute: async (...args) => toLosslessJson(await tool.execute(...args)),
  });

  if (ctx.tools && typeof ctx.tools.register === 'function') {
    registerTool({
      name: 'vault_list',
      description: 'List Secure Vault entries: name, ref (vault:<id>), aliases, kind, username, bound host, use-once, last used, use count. Values are never exposed. Add entries in Settings > Vault or via vault_request.',
      parameters: { type: 'object', properties: {} },
      output: textOutput,
      execute: async (args = {}, exec) => {
        assertEnabled();
        const pending = store.pending();
        return {
          entries: service.listEntries(exec),
          settings: store.settings(),
          pendingRequests: pending.requests.filter((r) => r.status === 'pending')
            .map((r) => ({ id: r.id, name: r.name, kind: r.kind })),
          pendingApprovals: pending.approvals.filter((a) => a.status === 'pending')
            .map((a) => ({ id: a.id, entry: a.entryName, scope: a.scope })),
        };
      },
    });
    registerTool({
      name: 'vault_request',
      description: 'Ask the user to store a secret in the Secure Vault. Creates a pending request the user fills in Settings > Vault / the vault banner — the value never passes through chat or the model. Returns status ready (entry exists), or pending_fill with instructions. Call again after the user fills it to confirm. NEVER ask the user to paste a secret in chat instead.',
      parameters: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Entry name, e.g. "Coolify API key"' },
          kind: { type: 'string', description: 'api_key | token | password | username_password | custom' },
          purpose: { type: 'string', description: 'Why it is needed (shown to the user)' },
          host: { type: 'string', description: 'Host the credential may be sent to, e.g. https://api.example.com (bare host = https:443)' },
          useOnce: { type: 'boolean', description: 'Delete after first use' },
        },
        required: ['name'],
      },
      output: textOutput,
      execute: async (args = {}, exec) => {
        assertEnabled();
        return service.requestEntry(args, exec);
      },
    });
    registerTool({
      name: 'vault_run',
      description: 'Run a shell command with vault secrets injected as environment variables (env maps VAR_NAME to a vault ref/name). Values never appear in the command, argv or output (scrubbed). Existing entries are used without asking in the default never-ask approval mode; in ask modes it may return status pending_approval — ask the user to approve in Settings > Vault, then retry the same call. A missing entry errors: call vault_request so the user can fill it.',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'Shell command; reference secrets as $VAR_NAME' },
          env: { type: 'object', description: 'Map of VAR_NAME -> vault entry ref or name' },
          cwd: { type: 'string' },
          timeoutSeconds: { type: 'number' },
        },
        required: ['command', 'env'],
      },
      output: textOutput,
      execute: async (args = {}, exec) => {
        assertEnabled();
        return service.run(args, exec);
      },
    });
    registerTool({
      name: 'vault_fetch',
      description: 'HTTP fetch with a vault credential injected as a header server-side (authScheme bearer|basic|header, headerName for header scheme). Origin-bound (scheme+host+port): a bound entry is refused for other origins, plaintext http only for an explicit http binding, private/loopback destinations only when bound to that exact origin, origin-changing redirects never carry the credential, the first fetch binds an unbound entry. Response is scrubbed. Existing entries are used without asking in the default never-ask approval mode; in ask modes it may return status pending_approval. A missing entry errors: call vault_request so the user can fill it.',
      parameters: {
        type: 'object',
        properties: {
          url: { type: 'string' },
          entry: { type: 'string', description: 'Vault entry ref or name' },
          authScheme: { type: 'string', description: 'bearer | basic | header (default: basic for username_password, else bearer)' },
          headerName: { type: 'string', description: 'Header name for authScheme=header (default x-api-key)' },
          method: { type: 'string' },
          headers: { type: 'object', description: 'Extra non-secret headers' },
          body: { type: 'string' },
        },
        required: ['url', 'entry'],
      },
      output: textOutput,
      execute: async (args = {}, exec) => {
        assertEnabled();
        return service.fetch(args, exec);
      },
    });
  }

  if (ctx.commands && typeof ctx.commands.register === 'function') {
    ctx.commands.register({
      name: 'vault',
      description: 'Secure Vault: status, list, pending, rotate',
      input: { hint: '[status|list|pending|rotate]' },
      async handler(invocation) {
        const tokens = String(invocation.rawInput ?? '').trim().split(/\s+/).filter(Boolean);
        const [sub = 'status'] = tokens;
        try {
          assertEnabled();
          switch (sub) {
            case 'status': {
              const settings = store.settings();
              const pending = store.pending();
              return {
                kind: 'success',
                text: [
                  `dsh-vault: ${config.enabled ? 'ON' : 'OFF'} · data ${store.dir} · key ${store.keySource ?? (process.env.DSH_VAULT_KEY ? 'env' : 'keyfile')}`,
                  `entries: ${store.listEntries().length} · approval mode: ${settings.approvalMode} (${{ never: 'existing entries used without asking; only a missing entry prompts a fill form', 'first-use': 'approve first use per conversation', strict: 'approve every use' }[settings.approvalMode]}) · allow in shell: ${settings.allowShell ? 'ON' : 'OFF (fetch only)'}`,
                  `pending: ${pending.requests.filter((r) => r.status === 'pending').length} fill request(s), ${pending.approvals.filter((a) => a.status === 'pending').length} approval(s) — decide in Settings > Vault`,
                  'commands: /vault status|list|pending|rotate · manage in Settings > Vault',
                ].join('\n'),
              };
            }
            case 'list': {
              const entries = store.listEntries();
              return {
                kind: 'success',
                text: entries.length
                  ? entries.map((e) => `${e.name} [${e.kind}] ${e.ref}${e.host ? ` -> ${e.host}` : ''}${e.useOnce ? ' · use-once' : ''} · used ${e.useCount}x`).join('\n')
                  : 'Vault is empty. Add an entry in Settings > Vault.',
              };
            }
            case 'pending': {
              const pending = store.pending();
              const lines = [
                ...pending.requests.filter((r) => r.status === 'pending')
                  .map((r) => `fill: "${r.name}" [${r.kind}]${r.purpose ? ` — ${r.purpose}` : ''}`),
                ...pending.approvals.filter((a) => a.status === 'pending')
                  .map((a) => `approve: use "${a.entryName}" (${a.scope})`),
              ];
              return { kind: 'success', text: lines.length ? lines.join('\n') : 'Nothing pending.' };
            }
            case 'rotate': {
              const result = store.rotateKey();
              return {
                kind: 'success',
                text: `vault master key rotated; ${result.entries} entr${result.entries === 1 ? 'y' : 'ies'} re-encrypted under the new keyfile (old pair shredded).`,
              };
            }
            default:
              return { kind: 'error', text: `Unknown subcommand "${sub}". Use /vault status|list|pending|rotate` };
          }
        } catch (error) {
          return { kind: 'error', text: `Error: ${rt.service.scrubber.scrub(error?.message ?? String(error))}` };
        }
      },
    });
  }

  const registerPrompt = (systemPrompt) => {
    if (!systemPrompt || typeof systemPrompt.section !== 'function') return;
    try {
      systemPrompt.section({
        name: 'dsh-vault:guide',
        order: 1660,
        interpolate: false,
        text: GUIDE,
        retirement: 'The Secure Vault instructions no longer apply.',
      });
    } catch (error) {
      logger?.warn?.(`dsh-vault: guide section failed: ${error?.message ?? error}`);
    }
  };
  const registeredWebServers = new WeakSet();
  const registerRoutes = (webServer, scoped = ctx) => {
    if (!webServer || typeof webServer.register !== 'function') return;
    if (registeredWebServers.has(webServer)) return;
    registeredWebServers.add(webServer);
    // Routes close over rt.* proxies so a profileContext relocation
    // (adoptProfile replaces rt.store/service) is picked up per
    // request; enabled is read live so disabling the plugin in config
    // kills the routes too.
    const proxied = createVaultRoutes({ store, service, logger, enabled: () => config.enabled });
    const registerAll = () => {
      const disposers = [];
      try {
        for (const route of proxied) disposers.push(webServer.register(route));
      } catch (error) {
        for (const dispose of disposers) { try { dispose?.(); } catch { /* partial */ } }
        logger?.warn?.(`dsh-vault: settings routes unavailable (${error?.message ?? error})`);
        return () => {};
      }
      return () => {
        for (const dispose of disposers) { try { dispose?.(); } catch { /* gone */ } }
      };
    };
    if (typeof scoped.effect === 'function') scoped.effect(registerAll, 'dsh-vault: settings routes');
    else registerAll();
  };
  registerRoutes(optionalService('webServer'));
  registerPrompt(optionalService('systemPrompt'));
  if (typeof ctx.inject === 'function') {
    ctx.inject(['profileContext'], (scoped) => adoptProfile(scoped.profileContext));
    ctx.inject(['webServer'], (scoped) => registerRoutes(scoped.webServer, scoped));
    ctx.inject(['systemPrompt'], (scoped) => registerPrompt(scoped.systemPrompt));
    ctx.inject(['settings'], (scoped) => {
      if (scoped.settings && typeof scoped.settings.configure === 'function') {
        scoped.effect(() => scoped.settings.configure({ auto: false }, ctx.fiber));
      }
    });
  }
  logger?.info?.(`dsh-vault: loaded (enabled=${config.enabled}, entries=${rt.store.listEntries().length}, data=${rt.store.dir})`);
  return rt;
}

export const __internals = { VaultStore, VaultService, createVaultRoutes, publicEntry, GUIDE };
