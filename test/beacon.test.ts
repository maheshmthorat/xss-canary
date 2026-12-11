import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { createBeacon } from '../src/beacon.ts';
import type { CanaryAlert } from '../src/types.ts';

const realNavigator = globalThis.navigator;
const realFetch = globalThis.fetch;
const realNow = Date.now;

function setNavigator(nav: unknown): void {
  Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true, writable: true });
}
function setFetch(fn: unknown): void {
  globalThis.fetch = fn as typeof fetch;
}
function stubFetchOk(): { calls: Array<{ url: string; init: RequestInit }> } {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  setFetch(async (url: string, init?: RequestInit) => {
    calls.push({ url, init: init as RequestInit });
    return { ok: true } as Response;
  });
  return { calls };
}

afterEach(() => {
  setNavigator(realNavigator);
  globalThis.fetch = realFetch;
  Date.now = realNow;
});

function alert(target = 'tok', vector: CanaryAlert['vector'] = 'global_read'): CanaryAlert {
  return {
    id: 't:1',
    timestamp: new Date().toISOString(),
    vector,
    target,
    canaryToken: 't',
    pageUrl: 'https://app.example.com/',
    userAgent: 'test',
    origin: { type: 'script', scriptUrl: 'https://evil.example/x.js' },
    stack: ['at steal (https://evil.example/x.js:1:1)'],
  };
}

describe('createBeacon transport', () => {
  it('prefers sendBeacon and sends a JSON blob', async () => {
    const seen: Array<{ url: string; type: string; text: string }> = [];
    setNavigator({
      sendBeacon: (url: string, data: BodyInit) => {
        void (data as Blob).text().then((text) => seen.push({ url, type: (data as Blob).type, text }));
        return true;
      },
    });
    setFetch(() => {
      throw new Error('fetch must not be called');
    });
    const beacon = createBeacon({ endpoint: '/api/beacon' });
    const payload = alert();
    assert.equal(beacon.send(payload), true);
    await new Promise((r) => setTimeout(r, 0));
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, '/api/beacon');
    assert.equal(seen[0].type, 'application/json');
    assert.deepEqual(JSON.parse(seen[0].text), payload);
  });

  it('falls back to fetch keepalive when sendBeacon is missing, false, or throws', () => {
    const navigators: unknown[] = [
      {},
      { sendBeacon: () => false },
      {
        sendBeacon: () => {
          throw new Error('nope');
        },
      },
    ];
    for (const nav of navigators) {
      setNavigator(nav);
      const { calls } = stubFetchOk();
      const beacon = createBeacon({ endpoint: '/api/beacon' });
      assert.equal(beacon.send(alert()), true);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, '/api/beacon');
      assert.equal(calls[0].init.method, 'POST');
      assert.equal(calls[0].init.keepalive, true);
      assert.equal(calls[0].init.headers?.['Content-Type' as never], 'application/json');
    }
  });

  it('swallows fetch rejections and synchronous throws', async () => {
    setNavigator({});
    setFetch(() => Promise.reject(new Error('down')));
    assert.equal(createBeacon({ endpoint: '/x' }).send(alert()), true);
    setFetch(() => {
      throw new Error('sync');
    });
    assert.equal(createBeacon({ endpoint: '/x' }).send(alert()), true);
    await new Promise((r) => setTimeout(r, 0)); // let the rejection land — must be handled
  });
});

describe('createBeacon rate limiting', () => {
  it('dedupes per (vector,target) within cooldownMs', () => {
    let now = 1_000;
    Date.now = () => now;
    setNavigator({});
    const { calls } = stubFetchOk();
    const beacon = createBeacon({ endpoint: '/x', cooldownMs: 30_000, maxBeaconsPerSession: 10 });
    assert.equal(beacon.send(alert('a')), true);
    assert.equal(beacon.send(alert('a')), false); // same pair, within cooldown
    assert.equal(beacon.send(alert('b')), true); // different target
    assert.equal(beacon.send(alert('a', 'storage_read')), true); // different vector
    now += 30_001;
    assert.equal(beacon.send(alert('a')), true); // cooldown expired
    assert.equal(calls.length, 4);
  });

  it('enforces maxBeaconsPerSession', () => {
    setNavigator({});
    const { calls } = stubFetchOk();
    const beacon = createBeacon({ endpoint: '/x', cooldownMs: 0, maxBeaconsPerSession: 2 });
    assert.equal(beacon.send(alert('a')), true);
    assert.equal(beacon.send(alert('b')), true);
    assert.equal(beacon.send(alert('c')), false);
    assert.equal(calls.length, 2);
  });

  it('does nothing without an endpoint', () => {
    setNavigator({
      sendBeacon: () => {
        throw new Error('must not be called');
      },
    });
    assert.equal(createBeacon({}).send(alert()), false);
  });
});
