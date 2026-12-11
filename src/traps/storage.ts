import type { CanaryTrigger, StorageTrap } from '../types.ts';

interface Seeded {
  area: Storage;
  name: 'localStorage' | 'sessionStorage';
  key: string;
  fake: string;
}

/**
 * Seed decoy entries, then wrap `Storage.prototype` (`getItem`/`key(i)`) so
 * reads of a decoy fire `storage_read` — while every call still delegates to
 * the native method. (A decoy deleted via native `removeItem`/`clear()` keeps
 * tripping `storage_read` on later access attempts.) A Proxy around
 * `window.<storage>` also traps
 * property reads (`localStorage.auth_refresh_token`). Object.keys enumeration
 * is caught indirectly: iterating then reading a decoy trips `key(i)`/`getItem`.
 * Keys that already hold a real app value are skipped entirely (never overwritten,
 * never trapped), and locations that throw on access (blocked cookies, sandboxed
 * frames) are skipped silently. Teardown restores the prototype **before**
 * un-seeding, so destroy itself never fires a false alarm.
 */
export function installStorageTraps(
  win: Window,
  traps: readonly StorageTrap[],
  trigger: CanaryTrigger,
  token: string,
): () => void {
  const cleanups: Array<() => void> = [];
  const seeded: Seeded[] = [];
  const areaOf = (name: StorageTrap['storage']): Storage | null => {
    try {
      return win[name] as Storage;
    } catch {
      return null;
    }
  };

  for (const trap of traps) {
    const area = areaOf(trap.storage);
    if (!area) continue;
    try {
      if (area.getItem(trap.key) !== null) continue; // real app key — leave it alone
      const fake = trap.fakeValue ?? `${trap.key}_canary_${token.slice(0, 8)}`;
      area.setItem(trap.key, fake);
      seeded.push({ area, name: trap.storage, key: trap.key, fake });
      cleanups.push(() => {
        try {
          delete (area as unknown as Record<string, unknown>)[trap.key];
          if (area.getItem(trap.key) === fake) area.removeItem(trap.key);
        } catch {
          /* storage unavailable */
        }
      });
    } catch {
      /* storage blocked for this area — other traps still install */
    }
  }

  // Property-access trap: a Proxy around window.<storage> (spec-configurable
  // in compliant engines). If the attribute is unforgeable somewhere, the
  // prototype wrapping below still covers getItem/key(i).
  for (const name of ['localStorage', 'sessionStorage'] as const) {
    const mine = seeded.filter((s) => s.name === name);
    if (!mine.length) continue;
    try {
      const area = areaOf(name) as Storage;
      const prior = Object.getOwnPropertyDescriptor(win, name);
      const proxy = new Proxy(area, {
        get(t, p) {
          const v = Reflect.get(t, p, t);
          if (typeof p === 'string' && mine.some((s) => s.key === p)) {
            trigger({ vector: 'storage_read', target: `${name}.${p}` });
          }
          return typeof v === 'function' ? v.bind(t) : v;
        },
      });
      Object.defineProperty(win, name, { value: proxy, configurable: true });
      cleanups.push(() => {
        try {
          if (prior) Object.defineProperty(win, name, prior);
          else delete (win as unknown as Record<string, unknown>)[name];
        } catch {
          /* attribute already restored */
        }
      });
    } catch {
      /* unforgeable attribute — prototype wrapping below still covers getItem */
    }
  }

  if (seeded.length) {
    try {
      const proto = (win as unknown as { Storage: typeof Storage }).Storage.prototype as unknown as Record<string, any>;
      if (typeof proto.getItem === 'function') {
        const orig: Record<string, any> = { getItem: proto.getItem, key: proto.key };
        const find = (area: unknown, key: string): Seeded | undefined =>
          seeded.find((s) => s.area === (area as Storage) && s.key === key);
        // One wrapper shape for all four methods: delegate natively, then report.
        // The check callback adds a frame between wrapper and trigger — hence skip=4.
        const wrap = (name: string, check: (self: Storage, args: unknown[], result: unknown) => void): void => {
          const fn = orig[name];
          proto[name] = function (this: Storage, ...args: unknown[]) {
            const r = fn.apply(this, args);
            check(this, args, r);
            return r;
          };
        };
        // One extra frame (reportRead) — hence skip=5 for read reports.
        const reportRead = (self: Storage, key: string, detail?: string): void => {
          const s = find(self, key);
          if (s) trigger({ vector: 'storage_read', target: `${s.name}.${s.key}`, detail }, 5);
        };
        wrap('getItem', (self, args) => reportRead(self, String(args[0])));
        wrap('key', (self, args, result) => {
          if (typeof result === 'string') reportRead(self, result, `key(${args[0]})`);
        });
        // Restored first on teardown (cleanups run in reverse) so un-seeding stays silent.
        cleanups.push(() => {
          proto.getItem = orig.getItem;
          proto.key = orig.key;
        });
      }
    } catch {
      /* Storage.prototype frozen — seeded entries still trip the proxy trap */
    }
  }

  return () => {
    for (const fn of [...cleanups].reverse()) {
      try {
        fn();
      } catch {
        /* already gone */
      }
    }
  };
}
