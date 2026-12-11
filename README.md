# xss-canary

[![npm](https://img.shields.io/npm/v/xss-canary)](https://www.npmjs.com/package/xss-canary) [![bundle](https://img.shields.io/bundlephobia/minzip/xss-canary)](https://bundlephobia.com/package/xss-canary) [![license](https://img.shields.io/npm/l/xss-canary)](https://github.com/maheshmthorat/xss-canary/blob/main/LICENSE)

Catch XSS payloads and rogue extensions touching decoys they should never reach.

A zero-dependency, client-side **runtime security tripwire**. It plants realistic honey-tokens — fake `window` globals, decoy `localStorage`/`sessionStorage` credentials, and invisible DOM inputs/links — that legitimate application code never touches. The moment anything reads, enumerates, or mutates a decoy, `xss-canary` silently fires a forensic beacon with the offender's stack trace, script/extension origin, and the canary token (so you can correlate it later if the fake credential is replayed against your API).

Targets what CSP/WAF miss: DOM-based XSS and rogue browser extensions scraping tokens, enumerating globals, or harvesting hidden form fields after page load.

- **Three tripwire layers:** fake `window` globals, seeded `localStorage`/`sessionStorage` credentials, inert decoy DOM nodes
- **Forensic beacons:** cleaned stack trace + script/extension origin per alert, deduped and rate-limited, silent on failure
- **Clean teardown:** `destroy()` restores prototypes, globals, storage and DOM exactly; SSR-safe no-op on the server
- **Zero dependencies.** 2,958 bytes minified + gzipped, `sideEffects: false`, ESM + CJS with types.

## Install

```bash
npm install xss-canary          # latest (default dist-tag)
npm install xss-canary@canary   # canary dist-tag — same release, alternative tag
```

## Quickstart

```ts
import { initCanary } from 'xss-canary';

const canary = initCanary({
  endpoint: '/api/security/canary-beacon',
  appId: 'web-dashboard-prod',
  traps: {
    globals: [
      { key: '__INTERNAL_API_TOKEN__', fakeValue: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.canary.sig' },
      { key: '__ADMIN_SESSION__', fakeValue: 'sess_live_9f8e7d6c5b4a' },
      // Object fakes are returned behind an enumerating Proxy: reading
      // .apiKey fires global_read, Object.keys() fires global_enumerate.
      { key: '__APP_CONFIG__', fakeValue: { apiKey: 'sk_live_canary', region: 'eu' } },
    ],
    storage: [
      { storage: 'localStorage', key: 'auth_refresh_token', fakeValue: 'rt_canary_882910' },
      { storage: 'sessionStorage', key: 'stripe_secret_hint', fakeValue: 'sk_test_canary_001' },
    ],
    dom: {
      enabled: true,
      decoyInputs: ['api_secret', 'csrf_master_token'],
      decoyLinks: ['/admin/export-users.csv'],
    },
  },
  cooldownMs: 30_000,          // per (vector, target) suppression window
  maxBeaconsPerSession: 10,    // hard cap per page session
  onTrigger: (alert) => {      // return false to suppress this beacon
    console.warn('[xss-canary]', alert.vector, alert.target);
    return true;
  },
});

// SPA route changes / test suites:
canary.destroy();
```

Anything that now reads `window.__INTERNAL_API_TOKEN__`, calls
`localStorage.getItem('auth_refresh_token')`, enumerates `__APP_CONFIG__`, or
reads a hidden input's `.value` dispatches this payload to your endpoint
(`navigator.sendBeacon` first — survives page unload if the payload immediately
redirects the victim — with a `fetch(..., { keepalive: true })` fallback):

```jsonc
// Illustrative sample: a rogue extension caught scraping a global trap.
{
  "id": "9f2c41ab77d03e51:1",
  "timestamp": "2026-12-11T04:51:14.932Z",
  "appId": "web-dashboard-prod",
  "vector": "global_read",
  "target": "__INTERNAL_API_TOKEN__",
  "canaryToken": "9f2c41ab77d03e51",
  "pageUrl": "https://app.example.com/dashboard",
  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) … Chrome/131.0.0.0 Safari/537.36",
  "origin": {
    "type": "extension",
    "extensionId": "abcdefghijklmnopabcdefghijklmnop",
    "scriptUrl": "chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js"
  },
  "stack": [
    "at steal (chrome-extension://abcdefghijklmnopabcdefghijklmnop/content.js:42:17)",
    "at https://app.example.com/dashboard:1:1337"
  ]
}
```

`origin.type` is one of `extension` (Chrome/Firefox/Safari extension ids parsed
from the stack), `script` (third-party/page script URL), `inline` (eval/anonymous
code), or `unknown`.

## The three tripwire layers

| Layer | Planted decoys | Fires (`vector`) |
| --- | --- | --- |
| **Globals** (`src/traps/globals.ts`) | Non-enumerable, configurable getters on `window`; object fakes behind a Proxy | `global_read` (value or `<key>.<prop>` read), `global_enumerate` (`Object.keys(config)`) |
| **Storage** (`src/traps/storage.ts`) | Seeded decoy entries + wrapped `Storage.prototype.getItem`/`key(i)` + a Proxy around `window.localStorage`/`sessionStorage` | `storage_read` (`localStorage.auth_refresh_token`, incl. `key(i)` iteration detail) |
| **DOM** (`src/traps/dom.ts`) | Inert, off-screen, `aria-hidden` container with hidden inputs decoy links; `.value`/`.href` getter traps; `MutationObserver` | `dom_scrape` (property read), `dom_mutation` (attribute/childList/characterData change) |

Details that matter:

- **No collisions, ever.** Storage keys that already hold a real app value are
  skipped entirely (never overwritten, never trapped). Global keys that already
  exist as own properties are likewise left alone.
- **Native behavior preserved.** Every wrapped storage method delegates to the
  original; decoy getters return exactly what the native prototype descriptor
  would. `destroy()` restores prototype methods, the original
  `window.localStorage` attribute, deletes global traps, disconnects the
  observer, removes the container, and un-seeds storage entries — silently
  (teardown itself never fires an alert).
- **Accessibility/password-manager safe.** Decoys live in an
  `aria-hidden="true"`, `inert`, `data-nosnippet` container positioned off-screen,
  with `tabindex="-1"` — screen readers, keyboards, autofill, and password
  managers ignore them, and real form fields earlier in the DOM win any
  `querySelector` race.
- **Omitted `fakeValue`s are generated** from the per-session canary token
  (globals get a JWT-shaped string, storage/DOM get `<name>_canary_<token>`), so
  anything exfiltrated is traceable back to this session at your API.

## React / Next.js

```tsx
// app/providers.tsx  ('use client')
import { useEffect } from 'react';
import { initCanary } from 'xss-canary';

export function SecurityCanary() {
  useEffect(() => {
    const canary = initCanary({
      endpoint: '/api/security/canary-beacon',
      appId: 'web-dashboard-prod',
      traps: {
        globals: [{ key: '__INTERNAL_API_TOKEN__' }],
        storage: [{ storage: 'localStorage', key: 'auth_refresh_token' }],
        dom: { decoyInputs: ['api_secret'], decoyLinks: ['/admin/export-users.csv'] },
      },
    });
    return () => canary.destroy(); // StrictMode-safe: destroy fully disarms
  }, []);
  return null;
}
```

On the server (`window` undefined) `initCanary`/`createCanary` return an inert
handle — safe to import and call from SSR-rendered code (Next.js, Remix, Nuxt).
`createCanary(options)` returns a lazy handle (`handle.init()` arms it when the
DOM is ready); both are idempotent while active, so double-invocation under
React StrictMode never double-traps. Call `destroy()` before re-initializing
with a different config.

Minimal beacon endpoint (Next.js route handler sketch — adapt to your stack;
`sendBeacon` POSTs the raw JSON body):

```ts
// app/api/security/canary-beacon/route.ts
export async function POST(req: Request) {
  const alert = JSON.parse(await req.text());
  // TODO: persist + alert. Correlate alert.canaryToken if the fake
  // credential (e.g. rt_canary_…) is ever replayed against your API.
  return new Response(null, { status: 204 });
}
```

Keep the endpoint **same-origin** where you can: cross-origin `sendBeacon` with
an `application/json` Blob can involve CORS preflights.

## Options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `endpoint` | `string` | — | Beacon POST target. Omit to receive alerts only via `onTrigger`. |
| `appId` | `string` | — | Copied into every alert for multi-app backends. |
| `traps.globals` | `{ key, fakeValue? }[]` | `[]` | `window` getter traps. Object `fakeValue`s get the enumerating Proxy. |
| `traps.storage` | `{ storage, key, fakeValue? }[]` | `[]` | Storage decoys. Skipped if the key already exists. |
| `traps.dom` | `{ enabled?, decoyInputs?, decoyLinks? } \| boolean` | off | DOM decoys. A present object defaults `enabled: true`. |
| `cooldownMs` | `number` | `30000` | Suppress repeats of the same `(vector, target)` for this long. |
| `maxBeaconsPerSession` | `number` | `10` | Hard cap on dispatched beacons per session. |
| `onTrigger` | `(alert) => boolean \| void` | — | Runs before dispatch; return `false` to suppress (doesn't consume cooldown). Throwing inside it is caught. |
| `stripQueryParams` | `boolean` | `true` | Strip `?…`/`#…` from `pageUrl` (query strings often carry tokens). |

Alert vectors: `global_read`, `global_enumerate`, `storage_read`, `dom_scrape`,
`dom_mutation`. Dispatch is `sendBeacon` → `fetch(keepalive)` fallback, fully
silent: failures are swallowed, never thrown into your page.

## False-positive prevention

- **Use distinctive keys** (`__INTERNAL_API_TOKEN__`, not `token`). Legitimate
  code never reads them, so any hit is interesting — but note `in` checks and
  `Object.getOwnPropertyDescriptor` are silent, while **`typeof window.X` does
  invoke the getter** (inherent to JS property access): don't feature-detect
  your own trap keys.
- **Triage by `origin`** in `onTrigger` or your backend: extensions are the
  high-signal case; your own bundles should never appear. Vendor/RUM scripts
  that enumerate `window` or storage are the usual noise — allowlist their
  `scriptUrl`s by returning `false`, or accept the capped volume
  (`cooldownMs` + `maxBeaconsPerSession` bound the damage).
- **`console.log(window.__APP_CONFIG__)` in dev** fires `global_read` — that's
  dev-only noise; non-enumerable traps stay hidden from `Object.keys(window)`.
- **Enumeration is caught indirectly** for storage: `Object.keys(localStorage)`
  alone doesn't fire, but iterating then reading the decoy trips `key(i)` /
  `getItem`. Likewise `element.getAttribute('value'|'href')` bypasses the
  `.value`/`.href` getter traps (mutation observation still applies).
- **Mutation origins are best-effort:** `MutationObserver` callbacks run
  asynchronously, so `dom_mutation` stack traces may not name the mutating
  script precisely — the *fact* and target of the mutation are the signal.
- Storage access that throws (blocked cookies, sandboxed frames) is skipped
  silently per-area rather than breaking your page.

## Development

```sh
npm install
npm test        # node:test + jsdom suite (43 tests)
npm run build   # tsup -> dist/index.js (ESM), dist/index.cjs (CJS), .d.ts
```

Tests use the built-in `node:test` runner and run TypeScript directly, which needs Node.js 22.18 or later.

### Publishing (maintainers)

Same pattern as the other apps: a plain publish lands on the `latest` dist-tag, then the same version is mirrored under the `canary` dist-tag.

```bash
npm login                                        # required first — publish returns 404/401 without it
npm publish --access public                      # dist-tag: latest (default)
npm dist-tag add xss-canary@1.0.0 canary         # secondary tag, same version
npm view xss-canary dist-tags                    # verify: { latest: '1.0.0', canary: '1.0.0' }
```

Layout: `src/types.ts` · `src/forensics.ts` (stack parsing/origin extraction) ·
`src/beacon.ts` (transport + rate limiting) · `src/traps/globals.ts` ·
`src/traps/storage.ts` · `src/traps/dom.ts` · `src/index.ts`
(`initCanary`, `createCanary`, `CanaryAlert`).

## License

MIT
