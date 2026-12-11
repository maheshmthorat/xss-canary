import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createCanary, initCanary } from '../src/index.ts';

// This file intentionally never installs jsdom globals: it runs in a plain
// Node process (like Next.js/Remix SSR), where `window` does not exist.
describe('SSR safety', () => {
  it('has no window/document in this process', () => {
    assert.equal(typeof (globalThis as { window?: unknown }).window, 'undefined');
    assert.equal(typeof (globalThis as { document?: unknown }).document, 'undefined');
  });

  it('initCanary returns an inert handle instead of throwing', () => {
    const canary = initCanary({ endpoint: '/api/beacon', appId: 'ssr-app' });
    assert.equal(canary.initialized, false);
    canary.init(); // still inert
    assert.equal(canary.initialized, false);
    canary.destroy();
    canary.destroy(); // idempotent
  });

  it('createCanary + init/destroy are safe no-ops on the server', () => {
    const canary = createCanary();
    assert.equal(canary.init(), canary);
    assert.equal(canary.initialized, false);
    canary.destroy();
  });
});
