import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { JSDOM } from 'jsdom';
import { createCanary, initCanary } from '../src/index.ts';
import type { CanaryAlert, CanaryHandle, CanaryOptions } from '../src/index.ts';

const dom = new JSDOM('<!doctype html><html><body><main id="app">hi</main></body></html>', {
  url: 'https://app.example.com/dashboard?session=SECRET#top',
  pretendToBeVisual: true,
});
const win = dom.window as unknown as Window & Record<string, any>;
(globalThis as Record<string, unknown>).window = win;
(globalThis as Record<string, unknown>).document = win.document;

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 10));
const realFetch = globalThis.fetch;

let current: CanaryHandle | undefined;
let alerts: CanaryAlert[] = [];

/** Arm a canary capturing alerts; per-test onTrigger behavior is layered on top. */
function arm(options: CanaryOptions = {}): CanaryHandle {
  alerts = [];
  current = initCanary({
    ...options,
    onTrigger: (alert) => {
      alerts.push(alert);
      return options.onTrigger?.(alert);
    },
  });
  return current;
}

afterEach(() => {
  current?.destroy();
  current = undefined;
  alerts = [];
  globalThis.fetch = realFetch;
  try {
    win.localStorage.clear();
    win.sessionStorage.clear();
  } catch {
    /* storage unavailable */
  }
  delete win.__REAL__;
});

const vectors = (): string[] => alerts.map((a) => `${a.vector}:${a.target}`);

describe('global traps', () => {
  it('fires on value read with forensic origin and a JWT-shaped canary', () => {
    arm({ traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } } });
    const value = win.__TOKEN__ as string;
    assert.match(value, /^eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\..+\.canary\.sig$/);
    assert.equal(alerts.length, 1);
    const alert = alerts[0];
    assert.equal(alert.vector, 'global_read');
    assert.equal(alert.target, '__TOKEN__');
    assert.equal(alert.origin.type, 'script');
    assert.match(alert.origin.scriptUrl ?? '', /canary\.test\.ts/);
    assert.ok(alert.stack.length >= 1 && alert.stack.length <= 8);
    assert.equal(alert.pageUrl, 'https://app.example.com/dashboard'); // query/hash stripped
    assert.ok(!alert.pageUrl.includes('SECRET'));
    assert.ok(alert.userAgent.length > 0);
    assert.equal(alert.canaryToken.length, 16);
    assert.match(alert.id, new RegExp(`^${alert.canaryToken}:1$`));
  });

  it('stays silent for in-operator and descriptor existence checks', () => {
    arm({ traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } } });
    assert.equal('__TOKEN__' in win, true);
    assert.ok(Object.getOwnPropertyDescriptor(win, '__TOKEN__'));
    assert.equal(alerts.length, 0);
  });

  it('proxies object fakes: property reads and enumeration both fire', () => {
    arm({
      traps: {
        globals: [{ key: '__APP_CONFIG__', fakeValue: { apiKey: 'sk_canary_x', region: 'eu' } }],
        storage: [],
        dom: { enabled: false },
      },
    });
    const cfg = win.__APP_CONFIG__ as { apiKey: string };
    assert.equal(cfg.apiKey, 'sk_canary_x');
    assert.deepEqual(vectors(), ['global_read:__APP_CONFIG__', 'global_read:__APP_CONFIG__.apiKey']);
    alerts = [];
    assert.deepEqual(Object.keys(cfg), ['apiKey', 'region']);
    assert.deepEqual(vectors(), ['global_enumerate:__APP_CONFIG__']);
  });

  it('never clobbers a pre-existing real global', () => {
    win.__REAL__ = 'real-value';
    arm({ traps: { globals: [{ key: '__REAL__', fakeValue: 'fake' }], storage: [], dom: { enabled: false } } });
    assert.equal(win.__REAL__, 'real-value');
    assert.equal(alerts.length, 0);
  });

});

describe('storage traps', () => {
  const storageTrapOptions: CanaryOptions = {
    traps: {
      globals: [],
      storage: [{ storage: 'localStorage', key: 'auth_refresh_token' }],
      dom: { enabled: false },
    },
  };

  it('seeds a decoy and fires on getItem reads', () => {
    arm(storageTrapOptions);
    const value = win.localStorage.getItem('auth_refresh_token') as string;
    assert.match(value, /^auth_refresh_token_canary_[0-9a-f]{8}$/);
    assert.deepEqual(vectors(), ['storage_read:localStorage.auth_refresh_token']);
  });

  it('fires on direct property access', () => {
    arm(storageTrapOptions);
    const value = win.localStorage.auth_refresh_token as string;
    assert.match(value, /^auth_refresh_token_canary_/);
    assert.deepEqual(vectors(), ['storage_read:localStorage.auth_refresh_token']);
  });

  it('fires when iteration via key(i) surfaces the decoy', () => {
    arm(storageTrapOptions);
    for (let i = 0; i < win.localStorage.length; i++) {
      if (win.localStorage.key(i) === 'auth_refresh_token') break;
    }
    assert.ok(alerts.some((a) => a.vector === 'storage_read' && a.detail?.startsWith('key(')));
  });

  it('preserves native clear() while keeping the decoy tripwire armed', () => {
    arm(storageTrapOptions);
    win.localStorage.setItem('unrelated', '1');
    win.localStorage.clear();
    assert.equal(win.localStorage.getItem('unrelated'), null);
    alerts = [];
    assert.equal(win.localStorage.getItem('auth_refresh_token'), null);
    assert.deepEqual(vectors(), ['storage_read:localStorage.auth_refresh_token']);
  });

  it('still trips storage_read when a removed decoy is accessed again', () => {
    arm(storageTrapOptions);
    win.localStorage.removeItem('auth_refresh_token');
    alerts = [];
    assert.equal(win.localStorage.getItem('auth_refresh_token'), null);
    assert.deepEqual(vectors(), ['storage_read:localStorage.auth_refresh_token']);
  });

  it('traps sessionStorage too', () => {
    arm({ traps: { globals: [], storage: [{ storage: 'sessionStorage', key: 'stripe_secret_hint' }], dom: { enabled: false } } });
    assert.match(win.sessionStorage.getItem('stripe_secret_hint') as string, /_canary_/);
    assert.deepEqual(vectors(), ['storage_read:sessionStorage.stripe_secret_hint']);
  });

  it('skips keys that already hold a real app value', () => {
    win.localStorage.setItem('auth_refresh_token', 'real-refresh');
    arm(storageTrapOptions);
    assert.equal(win.localStorage.getItem('auth_refresh_token'), 'real-refresh');
    assert.equal(alerts.length, 0);
  });

  it('destroy restores Storage.prototype and un-seeds entries silently', () => {
    const originalGetItem = win.Storage.prototype.getItem;
    const canary = arm(storageTrapOptions);
    canary.destroy();
    current = undefined;
    assert.equal(win.Storage.prototype.getItem, originalGetItem);
    assert.equal(win.localStorage.getItem('auth_refresh_token'), null);
    assert.equal(alerts.length, 0);
  });
});

describe('DOM traps', () => {
  const domOptions: CanaryOptions = {
    traps: {
      globals: [],
      storage: [],
      dom: { decoyInputs: ['api_secret'], decoyLinks: ['/admin/export-users.csv'] },
    },
  };

  it('injects an inert, aria-hidden decoy container', () => {
    arm(domOptions);
    const container = win.document.querySelector('[data-canary="xss-canary"]') as HTMLElement;
    assert.ok(container);
    assert.equal(container.getAttribute('aria-hidden'), 'true');
    assert.notEqual(container.getAttribute('inert'), null);
    const input = container.querySelector('input[name="api_secret"]') as HTMLInputElement;
    assert.equal(input.type, 'hidden');
    assert.equal(input.getAttribute('tabindex'), '-1');
    const link = container.querySelector('a') as HTMLAnchorElement;
    assert.equal(link.getAttribute('href'), '/admin/export-users.csv');
  });

  it('fires dom_scrape when a hidden input .value is read', () => {
    arm(domOptions);
    const input = win.document.querySelector('input[name="api_secret"]') as HTMLInputElement;
    assert.match(input.value, /^api_secret_canary_/);
    assert.deepEqual(vectors(), ['dom_scrape:input[name="api_secret"]']);
  });

  it('fires dom_scrape when a decoy link .href is read', () => {
    arm(domOptions);
    const link = win.document.querySelector('a[href="/admin/export-users.csv"]') as HTMLAnchorElement;
    assert.equal(link.href, 'https://app.example.com/admin/export-users.csv');
    assert.deepEqual(vectors(), ['dom_scrape:a[href="/admin/export-users.csv"]']);
  });

  it('fires dom_mutation when a decoy node is modified or removed', async () => {
    arm(domOptions);
    const input = win.document.querySelector('input[name="api_secret"]') as HTMLInputElement;
    input.setAttribute('value', 'pwned');
    await tick();
    assert.ok(alerts.some((a) => a.vector === 'dom_mutation' && a.detail === 'attributes'));

    alerts = [];
    input.remove();
    await tick();
    assert.ok(alerts.some((a) => a.vector === 'dom_mutation' && a.detail === 'childList'));
  });

  it('destroy removes the container and silences every DOM trap', async () => {
    const canary = arm(domOptions);
    const input = win.document.querySelector('input[name="api_secret"]') as HTMLInputElement;
    canary.destroy();
    current = undefined;
    assert.equal(win.document.querySelector('[data-canary="xss-canary"]'), null);
    void input.value; // getter still on the orphaned node, but trigger is disarmed
    input.setAttribute('value', 'x');
    await tick();
    assert.equal(alerts.length, 0);
  });
});

describe('beacon integration, dedupe, and lifecycle', () => {
  function stubFetch(): Array<{ url: string; init: RequestInit }> {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      calls.push({ url, init: init as RequestInit });
      return { ok: true } as Response;
    }) as typeof fetch;
    return calls;
  }

  it('POSTs the forensic payload via fetch fallback (jsdom has no sendBeacon)', () => {
    const calls = stubFetch();
    arm({
      endpoint: '/api/security/canary-beacon',
      appId: 'web-dashboard-prod',
      traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } },
    });
    void win.__TOKEN__;
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/security/canary-beacon');
    const payload = JSON.parse(calls[0].init.body as string) as CanaryAlert;
    assert.equal(payload.appId, 'web-dashboard-prod');
    assert.equal(payload.vector, 'global_read');
  });

  it('cooldown dedupes repeat triggers of the same target', () => {
    const calls = stubFetch();
    arm({
      endpoint: '/api/beacon',
      cooldownMs: 60_000,
      traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } },
    });
    void win.__TOKEN__;
    void win.__TOKEN__;
    assert.equal(calls.length, 1);
    assert.equal(alerts.length, 2); // onTrigger still sees both; only the beacon dedupes
  });

  it('maxBeaconsPerSession caps total dispatches', () => {
    const calls = stubFetch();
    arm({
      endpoint: '/api/beacon',
      maxBeaconsPerSession: 1,
      traps: { globals: [{ key: '__A__' }, { key: '__B__' }], storage: [], dom: { enabled: false } },
    });
    void win.__A__;
    void win.__B__;
    assert.equal(calls.length, 1);
  });

  it('onTrigger returning false suppresses dispatch without consuming cooldown', () => {
    const calls = stubFetch();
    let allow = false;
    arm({
      endpoint: '/api/beacon',
      cooldownMs: 60_000,
      onTrigger: () => allow,
      traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } },
    });
    void win.__TOKEN__;
    assert.equal(calls.length, 0);
    allow = true;
    void win.__TOKEN__;
    assert.equal(calls.length, 1);
  });

  it('initCanary is idempotent while active (StrictMode-safe)', () => {
    const first = arm({ traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } } });
    const second = initCanary({ endpoint: '/ignored-second-config' });
    assert.equal(second, first);
    void win.__TOKEN__;
    assert.equal(alerts.length, 1);
  });

  it('createCanary is lazy until init()', () => {
    alerts = [];
    const canary = createCanary({
      traps: { globals: [{ key: '__TOKEN__' }], storage: [], dom: { enabled: false } },
      onTrigger: (a) => {
        alerts.push(a);
      },
    });
    current = canary;
    assert.equal(canary.initialized, false);
    assert.equal(win.__TOKEN__, undefined);
    canary.init();
    assert.equal(canary.initialized, true);
    void win.__TOKEN__;
    assert.equal(alerts.length, 1);
  });

  it('plants nothing when no traps are configured', () => {
    arm({ endpoint: '/api/beacon' });
    assert.equal(win.document.querySelector('[data-canary="xss-canary"]'), null);
    assert.equal(win.__INTERNAL_API_TOKEN__, undefined);
    assert.equal(alerts.length, 0);
  });
});
