/**
 * client.js — browser half: Settings > Vault (entry cards, add/replace/
 * delete, pending fill requests + use approvals, protection toggles,
 * audit) plus a shell.overlay banner that surfaces pending requests/
 * approvals outside Settings. Secrets are write-only from here: forms
 * post values to same-origin routes, nothing ever reads a value back.
 * Styling uses host --dsw-* theme variables with neutral fallbacks.
 */
window.__ModuleLoader__.load({
  id: 'dsh-vault',
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });
    const React = require('react');
    const h = React.createElement;

    const LOCALE_NS = 'dsh-vault';
    const SECTION_ID = 'vault';
    const KINDS = ['api_key', 'token', 'password', 'username_password', 'custom'];
    const en = {
      nav: 'Vault',
      title: 'Secure Vault',
      intro: 'Secrets the agent can use without ever seeing: values are encrypted on the dsh host, injected server-side into shell env / fetch headers, and scrubbed from tool output. Existing entries are used without asking by default (Protection below); only a missing entry prompts you to fill it. There is no reveal — replace or delete instead.',
      add: 'Add entry',
      edit: 'Edit',
      remove: 'Delete',
      save: 'Save',
      cancel: 'Cancel',
      name: 'Name (e.g. Coolify API key)',
      kind: 'Kind',
      username: 'Username (optional)',
      host: 'Bound origin (optional, e.g. https://api.example.com, *.example.com, or explicit http://127.0.0.1:8080)',
      value: 'Secret value',
      valueKeep: 'Secret value (leave empty to keep existing)',
      useOnce: 'Use once — delete after first use',
      pendingTitle: 'Pending requests',
      approvalsTitle: 'Pending approvals',
      approve: 'Approve',
      deny: 'Deny',
      fill: 'Save secret',
      protection: 'Protection',
      approvalMode: 'Approval mode',
      modeNever: 'Never ask',
      modeNeverHint: 'Existing entries are used without asking; you are only prompted to fill an entry that does not exist yet. (default)',
      modeFirstUse: 'Ask first use per session',
      modeFirstUseHint: 'Approve the first use of each entry per conversation and scope.',
      modeStrict: 'Ask every use',
      modeStrictHint: 'Strict mode: approve every single vault use.',
      allowShell: 'Allow in shell — vault_run env injection (off = fetch only)',
      audit: 'Recent activity',
      loading: 'Loading vault…',
      loadFailed: 'Could not load the vault. Is the dsh-vault host plugin running?',
      empty: 'No vault entries yet.',
      confirmDelete: 'Delete vault entry {name}? This cannot be undone.',
      bannerFill: 'Vault: the agent asked you to store "{name}".',
      bannerApprove: 'Vault: approve using "{name}" ({scope})?',
      openSettings: 'Open Settings > Vault',
      dismiss: 'Dismiss',
      used: 'used {count}x',
      lastUsed: 'last used {when}',
      neverUsed: 'never used',
      boundTo: 'bound to {host}',
      rotate: 'Rotate master key',
      confirmRotate: 'Rotate the vault master key and re-encrypt all entries?',
      rotateEnvWarning: 'Rotate is unavailable while DSH_VAULT_KEY is set: the env key would override a rotated keyfile on restart. Unset it (keyfile mode) or rotate the env value yourself.',
    };
    let translate = null;
    const fill = (text, params = {}) => String(text).replace(/\{(\w+)\}/g, (_, k) => params[k] ?? `{${k}}`);
    const t = (key, params) => fill(translate ? translate(key, params) : en[key] ?? key, params);

    const V = {
      text: 'var(--dsw-alias-label-primary, inherit)',
      secondary: 'var(--dsw-alias-label-secondary, inherit)',
      tertiary: 'var(--dsw-alias-label-tertiary, inherit)',
      border: 'var(--dsw-alias-border-l2, rgba(127,127,127,0.3))',
      borderStrong: 'var(--dsw-alias-border-l3, rgba(127,127,127,0.45))',
      surface: 'var(--dsw-alias-bg-layer-1, transparent)',
      surface2: 'var(--dsw-alias-bg-layer-2, rgba(127,127,127,0.08))',
      accent: 'var(--dsw-alias-state-business-primary, #4c8dff)',
      error: 'var(--dsw-alias-state-error-primary, #d64545)',
      warn: 'var(--dsw-alias-state-warn-primary, #d9930d)',
      radius: 'var(--dsw-radius-md, 10px)',
      radiusSm: 'var(--dsw-radius-sm, 8px)',
    };
    const S = {
      root: { display: 'flex', flexDirection: 'column', gap: 14, color: V.text, maxWidth: 860 },
      title: { fontSize: 17, fontWeight: 650, margin: 0 },
      sectionTitle: { fontSize: 14, fontWeight: 650, margin: '6px 0 0' },
      intro: { color: V.secondary, margin: 0, lineHeight: 1.55, fontSize: 13 },
      card: {
        border: `1px solid ${V.border}`, borderRadius: V.radius, background: V.surface,
        padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 7,
      },
      row: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
      grow: { flex: 1, minWidth: 140 },
      muted: { color: V.tertiary, fontSize: 12, lineHeight: 1.5 },
      mono: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12 },
      button: {
        padding: '5px 11px', borderRadius: V.radiusSm, cursor: 'pointer', font: 'inherit',
        fontSize: 13, border: `1px solid ${V.borderStrong}`, background: 'transparent',
        color: V.text, whiteSpace: 'nowrap', minHeight: 36,
      },
      primary: {
        padding: '6px 14px', borderRadius: V.radiusSm, cursor: 'pointer', font: 'inherit',
        fontSize: 13, fontWeight: 600, border: `1px solid ${V.accent}`,
        background: V.accent, color: '#fff', whiteSpace: 'nowrap', minHeight: 36,
      },
      input: {
        padding: '7px 10px', borderRadius: V.radiusSm, font: 'inherit', fontSize: 13,
        color: V.text, border: `1px solid ${V.borderStrong}`,
        background: 'var(--dsw-alias-bg-base, transparent)', width: '100%', boxSizing: 'border-box',
      },
      label: { fontSize: 12, color: V.secondary, display: 'block', marginBottom: 3, fontWeight: 550 },
      grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 10 },
      badge: {
        fontSize: 11, fontWeight: 600, padding: '1px 7px', borderRadius: 999,
        border: `1px solid ${V.border}`, color: V.secondary, whiteSpace: 'nowrap',
      },
      chip: (active) => ({
        padding: '4px 11px', borderRadius: 999, cursor: 'pointer', font: 'inherit', fontSize: 12,
        border: `1px solid ${active ? V.accent : V.border}`,
        background: active ? V.accent : V.surface2, color: active ? '#fff' : V.text,
        whiteSpace: 'nowrap', minHeight: 32,
      }),
      error: { color: V.error, fontSize: 13 },
      banner: {
        position: 'fixed', left: 12, right: 12, bottom: 12, zIndex: 60, maxWidth: 560,
        margin: '0 auto', border: `1px solid ${V.warn}`, borderRadius: V.radius,
        background: 'var(--dsw-alias-bg-layer-2, #26262b)', color: V.text,
        padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 8,
        boxShadow: '0 8px 32px rgba(0,0,0,0.35)',
      },
    };

    async function api(path, body) {
      // x-dsh-vault header is required by the route guard (CSRF /
      // DNS-rebinding simple requests cannot set it).
      const res = await fetch(path, body === undefined
        ? { headers: { accept: 'application/json', 'x-dsh-vault': '1' } }
        : {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-dsh-vault': '1' },
          body: JSON.stringify(body),
        });
      const text = await res.text().catch(() => '');
      let data = {};
      try { data = JSON.parse(text); } catch { /* plain-text host error */ }
      if (!(data && typeof data === 'object')) data = {};
      if (!res.ok || data.ok === false) {
        // Surface status + server reason (0.2.4): a bare "is the host
        // plugin running?" hid guard rejections behind a proxy. The
        // host fence answers plain-text `forbidden`, keep that too.
        // Cap the JSON error too (0.2.5): a proxy error body can be
        // huge and would render whole / stick in banner state.
        const detail = (typeof data.error === 'string' && data.error
          ? data.error.slice(0, 200)
          : text.trim().slice(0, 120));
        throw new Error(detail ? `${res.status}: ${detail}` : `request failed (${res.status})`);
      }
      return data;
    }

    function Field({ label, children }) {
      return h('label', { style: { display: 'block' } },
        h('span', { style: S.label }, label), children);
    }

    function KindChips({ value, onChange }) {
      return h('div', { style: S.row, role: 'group', 'aria-label': t('kind') },
        KINDS.map((kind) => h('button', {
          key: kind, type: 'button', style: S.chip(value === kind),
          'aria-pressed': value === kind, onClick: () => onChange(kind),
        }, kind)));
    }

    const EMPTY_FORM = { name: '', kind: 'api_key', username: '', host: '', value: '', useOnce: false };

    function EntryForm({ initial, isEdit, onSave, onCancel }) {
      const [form, setForm] = React.useState(initial);
      const [error, setError] = React.useState('');
      const set = (patch) => setForm((prev) => ({ ...prev, ...patch }));
      const submit = async () => {
        try { await onSave(form); } catch (e) { setError(e.message); }
      };
      return h('div', { style: S.card },
        h('div', { style: S.grid },
          h(Field, { label: t('name') }, h('input', {
            style: S.input, value: form.name, autoComplete: 'off',
            onChange: (e) => set({ name: e.target.value }),
          })),
          h(Field, { label: t('username') }, h('input', {
            style: S.input, value: form.username, autoComplete: 'off',
            onChange: (e) => set({ username: e.target.value }),
          })),
          h(Field, { label: t('host') }, h('input', {
            style: S.input, value: form.host, autoComplete: 'off', placeholder: 'https://api.example.com',
            onChange: (e) => set({ host: e.target.value }),
          }))),
        h(Field, { label: t('kind') }, h(KindChips, { value: form.kind, onChange: (kind) => set({ kind }) })),
        h(Field, { label: isEdit ? t('valueKeep') : t('value') }, h('input', {
          style: S.input, type: 'password', value: form.value, autoComplete: 'new-password',
          onChange: (e) => set({ value: e.target.value }),
        })),
        h('label', { style: { ...S.row, fontSize: 13 } },
          h('input', {
            type: 'checkbox', checked: form.useOnce === true,
            onChange: (e) => set({ useOnce: e.target.checked }),
          }), t('useOnce')),
        error ? h('div', { style: S.error, role: 'alert' }, error) : null,
        h('div', { style: S.row },
          h('button', { type: 'button', style: S.primary, onClick: submit }, t('save')),
          h('button', { type: 'button', style: S.button, onClick: onCancel }, t('cancel'))));
    }

    function FillRequest({ request, onDone }) {
      const [value, setValue] = React.useState('');
      const [username, setUsername] = React.useState('');
      const [error, setError] = React.useState('');
      const submit = async () => {
        try {
          onDone(await api('/dsh-vault/requests/fill', { requestId: request.id, value, username }));
        } catch (e) { setError(e.message); }
      };
      return h('div', { style: S.card },
        h('div', { style: S.row },
          h('strong', { style: S.grow }, request.name),
          h('span', { style: S.badge }, request.kind),
          request.host ? h('span', { style: S.badge }, t('boundTo', { host: request.host })) : null,
          request.useOnce ? h('span', { style: S.badge }, 'use-once') : null),
        request.purpose ? h('div', { style: S.muted }, request.purpose) : null,
        h('div', { style: S.grid },
          request.kind === 'username_password'
            ? h(Field, { label: t('username') }, h('input', {
              style: S.input, value: username, autoComplete: 'off',
              onChange: (e) => setUsername(e.target.value),
            })) : null,
          h(Field, { label: t('value') }, h('input', {
            style: S.input, type: 'password', value, autoComplete: 'new-password',
            onChange: (e) => setValue(e.target.value),
          }))),
        error ? h('div', { style: S.error, role: 'alert' }, error) : null,
        h('div', { style: S.row },
          h('button', { type: 'button', style: S.primary, disabled: !value, onClick: submit }, t('fill')),
          h('button', {
            type: 'button', style: S.button,
            onClick: async () => {
              try { onDone(await api('/dsh-vault/requests/deny', { requestId: request.id })); }
              catch (e) { setError(e.message); }
            },
          }, t('deny'))));
    }

    function VaultSettings() {
      const [state, setState] = React.useState(null);
      const [error, setError] = React.useState('');
      const [adding, setAdding] = React.useState(false);
      const [editingId, setEditingId] = React.useState(null);
      const load = React.useCallback(async () => {
        try { setState(await api('/dsh-vault/state')); setError(''); }
        catch (e) { setError(e.message); }
      }, []);
      React.useEffect(() => {
        load();
        const timer = setInterval(load, 5000);
        return () => clearInterval(timer);
      }, [load]);
      if (!state) {
        return h('div', { style: S.root },
          h('h2', { style: S.title }, t('title')),
          h('p', { style: S.intro }, error ? `${t('loadFailed')} (${error})` : t('loading')));
      }
      // Returns success (0.2.2): forms close only when the save
      // actually succeeded, so a failed save keeps the typed secret.
      const act = async (promise) => {
        try { setState(await promise); setError(''); return true; }
        catch (e) { setError(e.message); return false; }
      };
      return h('div', { style: S.root },
        h('h2', { style: S.title }, t('title')),
        h('p', { style: S.intro }, t('intro')),
        error ? h('div', { style: S.error, role: 'alert' }, error) : null,

        state.requests.length ? h('h3', { style: S.sectionTitle }, t('pendingTitle')) : null,
        state.requests.map((request) => h(FillRequest, {
          key: request.id, request, onDone: (next) => setState(next),
        })),

        state.approvals.length ? h('h3', { style: S.sectionTitle }, t('approvalsTitle')) : null,
        state.approvals.map((approval) => h('div', { key: approval.id, style: S.card },
          h('div', { style: S.row },
            h('span', { style: S.grow }, t('bannerApprove', { name: approval.entryName, scope: approval.scope })),
            h('button', {
              type: 'button', style: S.primary,
              onClick: () => act(api('/dsh-vault/approvals/decide', { approvalId: approval.id, approve: true })),
            }, t('approve')),
            h('button', {
              type: 'button', style: S.button,
              onClick: () => act(api('/dsh-vault/approvals/decide', { approvalId: approval.id, approve: false })),
            }, t('deny'))))),

        h('div', { style: S.row },
          h('h3', { style: { ...S.sectionTitle, flex: 1 } }, t('title')),
          h('button', { type: 'button', style: S.primary, onClick: () => setAdding(true) }, t('add'))),
        adding ? h(EntryForm, {
          initial: EMPTY_FORM, isEdit: false,
          onCancel: () => setAdding(false),
          onSave: async (form) => { const ok = await act(api('/dsh-vault/entries', form)); if (ok) setAdding(false); },
        }) : null,
        state.entries.length === 0 && !adding
          ? h('div', { style: S.muted }, t('empty')) : null,
        state.entries.map((entry) => editingId === entry.id
          ? h(EntryForm, {
            key: entry.id, isEdit: true,
            initial: {
              name: entry.name, kind: entry.kind, username: entry.username ?? '',
              host: entry.host ?? '', value: '', useOnce: entry.useOnce,
            },
            onCancel: () => setEditingId(null),
            onSave: async (form) => {
              const ok = await act(api('/dsh-vault/entries/update', { id: entry.id, ...form }));
              if (ok) setEditingId(null);
            },
          })
          : h('div', { key: entry.id, style: S.card },
            h('div', { style: S.row },
              h('strong', { style: S.grow }, entry.name),
              h('span', { style: S.badge }, entry.kind),
              entry.host ? h('span', { style: S.badge }, t('boundTo', { host: entry.host })) : null,
              entry.useOnce ? h('span', { style: S.badge }, 'use-once') : null,
              h('button', { type: 'button', style: S.button, onClick: () => setEditingId(entry.id) }, t('edit')),
              h('button', {
                type: 'button', style: { ...S.button, color: V.error },
                onClick: () => {
                  if (window.confirm(t('confirmDelete', { name: entry.name }))) {
                    act(api('/dsh-vault/entries/delete', { id: entry.id }));
                  }
                },
              }, t('remove'))),
            h('div', { style: { ...S.muted, ...S.mono } }, entry.ref),
            h('div', { style: S.muted },
              `${t('used', { count: entry.useCount })} · ${entry.lastUsedAt ? t('lastUsed', { when: entry.lastUsedAt.slice(0, 16).replace('T', ' ') }) : t('neverUsed')}${entry.username ? ` · ${entry.username}` : ''}`))),

        h('h3', { style: S.sectionTitle }, t('protection')),
        h('div', { style: S.card },
          h('span', { style: S.label }, t('approvalMode')),
          h('div', { style: S.row, role: 'group', 'aria-label': t('approvalMode') },
            [['never', 'modeNever'], ['first-use', 'modeFirstUse'], ['strict', 'modeStrict']]
              .map(([mode, label]) => h('button', {
                key: mode, type: 'button',
                style: S.chip((state.settings.approvalMode ?? 'never') === mode),
                'aria-pressed': (state.settings.approvalMode ?? 'never') === mode,
                onClick: () => act(api('/dsh-vault/settings', { approvalMode: mode })),
              }, t(label)))),
          h('div', { style: S.muted }, t({
            never: 'modeNeverHint', 'first-use': 'modeFirstUseHint', strict: 'modeStrictHint',
          }[state.settings.approvalMode ?? 'never'])),
          h('label', { style: { ...S.row, fontSize: 13 } },
            h('input', {
              type: 'checkbox', checked: state.settings.allowShell,
              onChange: (e) => act(api('/dsh-vault/settings', { allowShell: e.target.checked })),
            }), t('allowShell')),
          h('div', { style: S.row },
            h('span', { style: S.muted }, `master key: ${state.keySource}`),
            h('button', {
              type: 'button',
              style: { ...S.button, opacity: state.keySource === 'env' ? 0.5 : 1 },
              disabled: state.keySource === 'env',
              title: state.keySource === 'env' ? t('rotateEnvWarning') : undefined,
              onClick: () => {
                if (window.confirm(t('confirmRotate'))) act(api('/dsh-vault/rotate', {}));
              },
            }, t('rotate'))),
          state.keySource === 'env'
            ? h('div', { style: { ...S.muted, color: V.warn }, role: 'note' }, t('rotateEnvWarning'))
            : null),

        h('h3', { style: S.sectionTitle }, t('audit')),
        h('div', { style: S.card },
          state.audit.length === 0 ? h('div', { style: S.muted }, '—') : null,
          state.audit.slice(0, 20).map((event, i) => h('div', {
            key: i, style: { ...S.muted, ...S.mono },
          }, `${event.at?.slice(0, 19).replace('T', ' ') ?? ''} ${event.event}${event.name ? ` ${event.name}` : ''}${event.scope ? ` (${event.scope})` : ''}${event.approvalMode ? ` [${event.approvalMode}]` : ''}`))));
    }

    let lastBannerPollError = '';

    /** shell.overlay banner: pending fill/approval without opening Settings. */
    function VaultBanner() {
      const [state, setState] = React.useState(null);
      const [bannerError, setBannerError] = React.useState('');
      const [dismissed, setDismissed] = React.useState(() => new Set());
      React.useEffect(() => {
        let alive = true;
        const load = async () => {
          try {
            const next = await api('/dsh-vault/state');
            if (alive) setState(next);
            lastBannerPollError = '';
          } catch (e) {
            // Stay silent in the UI (host plugin may be absent), but
            // log once per distinct failure so a guard rejection is
            // diagnosable in the browser console.
            if (e.message !== lastBannerPollError) {
              lastBannerPollError = e.message;
              console.warn(`[dsh-vault] banner state poll failed: ${e.message}`);
            }
          }
        };
        load();
        const timer = setInterval(load, 4000);
        return () => { alive = false; clearInterval(timer); };
      }, []);
      if (!state) return null;
      const request = state.requests.find((r) => !dismissed.has(r.id));
      const approval = state.approvals.find((a) => !dismissed.has(a.id));
      if (!request && !approval) return null;
      const dismiss = (id) => setDismissed((prev) => new Set(prev).add(id));
      const decide = async (approve) => {
        try {
          setState(await api('/dsh-vault/approvals/decide', { approvalId: approval.id, approve }));
          setBannerError('');
        } catch (e) { setBannerError(e.message); }
      };
      return h('div', { style: S.banner, role: 'alertdialog', 'aria-label': t('title') },
        bannerError ? h('div', { style: S.error, role: 'alert' }, bannerError) : null,
        request ? h(FillRequest, { request, onDone: (next) => setState(next) }) : null,
        approval ? h('div', { style: S.row },
          h('span', { style: S.grow }, t('bannerApprove', { name: approval.entryName, scope: approval.scope })),
          h('button', {
            type: 'button', style: S.primary, onClick: () => decide(true),
          }, t('approve')),
          h('button', {
            type: 'button', style: S.button, onClick: () => decide(false),
          }, t('deny'))) : null,
        h('div', { style: S.row },
          h('span', { style: { ...S.muted, flex: 1 } }, t('openSettings')),
          h('button', {
            type: 'button', style: S.button,
            onClick: () => dismiss(request?.id ?? approval?.id),
          }, t('dismiss'))));
    }

    function apply(ctx) {
      const locale = ctx.locale;
      if (locale && typeof locale.register === 'function' && typeof locale.bind === 'function') {
        const registerDictionaries = () => {
          const disposers = [locale.register(LOCALE_NS, 'en', en)]
            .filter((dispose) => typeof dispose === 'function');
          return () => { for (const dispose of disposers) dispose(); };
        };
        if (typeof ctx.effect === 'function') ctx.effect(registerDictionaries, 'dsh-vault: dictionaries');
        else registerDictionaries();
        const bound = locale.bind(LOCALE_NS);
        if (typeof bound === 'function') {
          translate = (key, params) => fill(bound(key, params) ?? en[key] ?? key, params);
        }
      }
      const registerSection = () => ctx.slots.inject('settings.section', () => ctx.slots.register(
        { name: 'settings.section', id: SECTION_ID, order: 14, label: () => t('nav'), locale: LOCALE_NS },
        () => h(VaultSettings, null),
      ));
      if (typeof ctx.effect === 'function') ctx.effect(registerSection, 'dsh-vault: settings section');
      else registerSection();
      // Pending banner in the frame overlay; hosts without the slot
      // never fire inject and Settings remains the decision surface.
      try {
        if (ctx.slots && typeof ctx.slots.inject === 'function'
          && typeof ctx.slots.register === 'function') {
          const registerBanner = () => ctx.slots.inject('shell.overlay', () => {
            console.info('[dsh-vault] shell.overlay banner registered');
            return ctx.slots.register(
              { name: 'shell.overlay', id: 'dsh-vault-banner', locale: LOCALE_NS },
              () => h(VaultBanner, null),
            );
          });
          if (typeof ctx.effect === 'function') ctx.effect(registerBanner, 'dsh-vault: banner');
          else registerBanner();
        }
      } catch { /* overlay unavailable; Settings > Vault still works */ }
    }

    exports.name = 'dsh-vault-ui';
    exports.apply = apply;
    exports.inject = ['slots', 'configForms', 'locale'];
    exports.__test = { LOCALE_NS, SECTION_ID, KINDS, en, fill, VaultSettings, VaultBanner, EntryForm, FillRequest, EMPTY_FORM };
    return module.exports;
  },
});
