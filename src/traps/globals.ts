import type { CanaryTrigger, GlobalTrap } from '../types.ts';

export interface GlobalTrapOptions {
  /** Session canary token, used to mint realistic default fake values. */
  token: string;
}

/**
 * Install non-enumerable, configurable getter traps on `window`.
 * `in` / `getOwnPropertyDescriptor` existence checks do not invoke the
 * getter and stay silent; value reads fire `global_read`. Object fakes are
 * returned behind a Proxy: property reads fire `global_read` (`<key>.<prop>`),
 * `Object.keys`/enumeration fires `global_enumerate`.
 * Keys that already exist as own properties are skipped (never clobber real app globals).
 * Note: `typeof window.X` also invokes the getter (inherent to JS property
 * access) — use distinctive key names no legitimate code probes for.
 */
export function installGlobalTraps(
  win: Window,
  traps: readonly GlobalTrap[],
  trigger: CanaryTrigger,
  opts: GlobalTrapOptions,
): () => void {
  const cleanups: Array<() => void> = [];

  for (const trap of traps) {
    let key: string;
    try {
      key = trap.key;
      if (!key || Object.getOwnPropertyDescriptor(win, key)) continue;
      // JWT-shaped default fake so exfiltrated tokens are traceable at your API.
      const fake: unknown = trap.fakeValue ?? `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.${opts.token}.canary.sig`;
      const value: unknown =
        fake !== null && typeof fake === 'object' && !(fake instanceof Date)
          ? new Proxy(fake as object, {
              get(t, p, r) {
                if (typeof p === 'string') trigger({ vector: 'global_read', target: `${key}.${p}` });
                return Reflect.get(t, p, r);
              },
              ownKeys(t) {
                trigger({ vector: 'global_enumerate', target: key });
                return Reflect.ownKeys(t);
              },
            })
          : fake;
      Object.defineProperty(win, key, {
        configurable: true,
        enumerable: false,
        get() {
          trigger({ vector: 'global_read', target: key });
          return value;
        },
      });
      cleanups.push(() => {
        delete (win as unknown as Record<string, unknown>)[key];
      });
    } catch {
      /* one broken trap must not abort the others */
    }
  }

  return () => {
    for (const fn of cleanups) {
      try {
        fn();
      } catch {
        /* already gone */
      }
    }
  };
}
