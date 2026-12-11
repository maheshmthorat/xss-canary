import { createBeacon } from './beacon.ts';
import type { Beacon } from './beacon.ts';
import { captureForensics, generateToken } from './forensics.ts';
import { installDomTraps } from './traps/dom.ts';
import { installGlobalTraps } from './traps/globals.ts';
import { installStorageTraps } from './traps/storage.ts';
import type {
  CanaryAlert,
  CanaryHandle,
  CanaryOptions,
  CanaryTrigger,
  GlobalTrap,
  StorageTrap,
} from './types.ts';

export type {
  AlertOrigin,
  CanaryAlert,
  CanaryHandle,
  CanaryOptions,
  CanaryTraps,
  CanaryTrigger,
  CanaryVector,
  DomTrapOptions,
  GlobalTrap,
  StorageTrap,
} from './types.ts';

type ResolvedTraps = {
  globals: GlobalTrap[];
  storage: StorageTrap[];
  dom: { decoyInputs: string[]; decoyLinks: string[] } | null;
};

/** Omitted layers are off; a present `dom` object defaults `enabled` to true. */
function resolveTraps(options: CanaryOptions): ResolvedTraps {
  const t = options.traps;
  return {
    globals: t?.globals ?? [],
    storage: t?.storage ?? [],
    dom:
      t?.dom && t.dom !== true && t.dom.enabled !== false
        ? { decoyInputs: t.dom.decoyInputs ?? [], decoyLinks: t.dom.decoyLinks ?? [] }
        : null,
  };
}

const getWindow = (): Window | undefined => {
  const win = (globalThis as { window?: Window }).window;
  return win?.document ? win : undefined;
};

let active: CanaryHandle | null = null;

/**
 * Create a canary handle without installing traps yet — call `init()` when
 * the DOM is ready (e.g. in a React effect). If a canary is already active,
 * that handle is returned instead (idempotent under React StrictMode's
 * double-effect; `destroy()` it first for a fresh configuration).
 * In SSR (`window` undefined) every method is a safe no-op.
 */
export function createCanary(options: CanaryOptions = {}): CanaryHandle {
  if (active) return active;

  let initialized = false;
  let token = generateToken();
  let seq = 0;
  let cleanups: Array<() => void> = [];
  let beacon: Beacon;

  const trigger: CanaryTrigger = (input, skip = 3) => {
    if (!initialized) return;
    try {
      const win = getWindow();
      if (!win) return;
      const { origin, stack } = captureForensics(skip);
      let pageUrl = '';
      try {
        const href = win.location?.href ?? '';
        pageUrl = (options.stripQueryParams ?? true) ? href.split(/[?#]/)[0] : href;
      } catch {
        /* location unavailable */
      }
      const alert: CanaryAlert = {
        id: `${token}:${++seq}`,
        timestamp: new Date().toISOString(),
        appId: options.appId,
        vector: input.vector,
        target: input.target,
        detail: input.detail,
        canaryToken: token,
        pageUrl,
        userAgent: win.navigator?.userAgent ?? '',
        origin,
        stack,
      };
      if (options.onTrigger) {
        let verdict: boolean | void;
        try {
          verdict = options.onTrigger(alert);
        } catch {
          verdict = undefined;
        }
        if (verdict === false) return;
      }
      beacon.send(alert);
    } catch {
      /* a tripwire must never break the host page */
    }
  };

  function init(): CanaryHandle {
    if (initialized) return handle;
    const win = getWindow();
    if (!win) return handle; // SSR: inert handle
    token = generateToken();
    seq = 0;
    beacon = createBeacon({
      endpoint: options.endpoint,
      cooldownMs: options.cooldownMs,
      maxBeaconsPerSession: options.maxBeaconsPerSession,
    });
    initialized = true;
    active = handle;
    const cfg = resolveTraps(options);
    const globals = cfg.globals;
    const run = (install: () => () => void): void => {
      try {
        cleanups.push(install());
      } catch {
        /* one failing layer must not abort the rest */
      }
    };
    if (globals.length) {
      run(() => installGlobalTraps(win, globals, trigger, { token }));
    }
    if (cfg.storage.length) {
      run(() => installStorageTraps(win, cfg.storage, trigger, token));
    }
    if (cfg.dom) {
      run(() => installDomTraps(win, { ...cfg.dom, token } as { decoyInputs: string[]; decoyLinks: string[]; token: string }, trigger));
    }
    return handle;
  }

  function destroy(): void {
    if (active === handle) active = null;
    if (!initialized) return;
    initialized = false;
    const pending = cleanups;
    cleanups = [];
    for (const fn of [...pending].reverse()) {
      try {
        fn();
      } catch {
        /* already gone */
      }
    }
  }

  const handle: CanaryHandle = {
    init,
    destroy,
    get initialized() {
      return initialized;
    },
  };

  return handle;
}

/**
 * Create (if needed) and immediately arm a canary. Safe to call more than
 * once — subsequent calls return the active handle. On the server this is a
 * no-op returning an inert handle.
 * @example const canary = initCanary({ endpoint: '/api/security/canary-beacon' });
 */
export function initCanary(options: CanaryOptions = {}): CanaryHandle {
  const handle = createCanary(options);
  handle.init();
  return handle;
}
