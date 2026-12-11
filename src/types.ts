/** What kind of tripwire fired. */
export type CanaryVector =
  | 'global_read'
  | 'global_enumerate'
  | 'storage_read'
  | 'dom_scrape'
  | 'dom_mutation';

/** Where the offending code appears to run. */
export interface AlertOrigin {
  type: 'extension' | 'script' | 'inline' | 'unknown';
  /** Script URL (or file path in SSR/test contexts) of the top frame. */
  scriptUrl?: string;
  /** e.g. a Chrome extension id parsed from `chrome-extension://<id>/…`. */
  extensionId?: string;
}

/** One forensic alert, as POSTed to your beacon endpoint. */
export interface CanaryAlert {
  /** `<canaryToken>:<sequence>` — unique per alert within the session. */
  id: string;
  /** ISO timestamp of the trigger. */
  timestamp: string;
  appId?: string;
  vector: CanaryVector;
  /** Global key, `localStorage.<key>`, `input[name="…"]`, selector, blocked URI… */
  target: string;
  /** Extra detail when useful: storage op (`removeItem`/`clear`/`key(i)`), mutation type, CSP directive. */
  detail?: string;
  /** Per-session honey-token id — correlate if the fake credential is replayed against your API. */
  canaryToken: string;
  /** Page URL at trigger time; query/hash stripped unless `stripQueryParams: false`. */
  pageUrl: string;
  userAgent: string;
  origin: AlertOrigin;
  /** Cleaned stack frames (top 8, internal frames stripped). */
  stack: string[];
}

/**
 * Internal callback every trap reports through. Implementations must never throw.
 * `skip` is the internal stack-frame count to strip (capture → trigger → … → caller);
 * traps that report through a helper pass a larger value.
 */
export type CanaryTrigger = (
  input: { vector: CanaryVector; target: string; detail?: string },
  skip?: number,
) => void;

/** A fake `window` global. Object values are returned behind an enumerating Proxy. */
export interface GlobalTrap {
  key: string;
  /** Omitted ⇒ a realistic generated canary (JWT-shaped, or an object for `*CONFIG*` keys). */
  fakeValue?: unknown;
}

export interface StorageTrap {
  storage: 'localStorage' | 'sessionStorage';
  key: string;
  /** Omitted ⇒ generated `<key>_canary_<token>` value. Skipped entirely if the key already exists. */
  fakeValue?: string;
}

export interface DomTrapOptions {
  enabled?: boolean;
  decoyInputs?: string[];
  decoyLinks?: string[];
}

export interface CanaryTraps {
  globals?: GlobalTrap[];
  storage?: StorageTrap[];
  dom?: DomTrapOptions | boolean;
}

export interface CanaryOptions {
  /** Beacon POST target. Omitted ⇒ alerts only go to `onTrigger` (local handling). */
  endpoint?: string;
  appId?: string;
  /** Tripwire layers to arm. Omitted layers are off — there are no implicit defaults. */
  traps?: CanaryTraps;
  /** Per-(vector,target) suppression window. @default 30000 */
  cooldownMs?: number;
  /** Hard cap on dispatched beacons per session. @default 10 */
  maxBeaconsPerSession?: number;
  /** Called with every alert before dispatch. Return `false` to suppress the beacon. */
  onTrigger?: (alert: CanaryAlert) => boolean | void;
  /**
   * Strip `?…`/`#…` from `pageUrl` in alerts. @default true
   * (query strings often carry tokens — keep this on unless you need them).
   */
  stripQueryParams?: boolean;
}

export interface CanaryHandle {
  /** Install all traps. No-op if already initialized or in SSR. Returns this handle. */
  init(): CanaryHandle;
  /** Remove every trap and restore the environment exactly. Safe to call repeatedly. */
  destroy(): void;
  readonly initialized: boolean;
}
