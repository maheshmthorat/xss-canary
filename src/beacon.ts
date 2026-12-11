import type { CanaryAlert } from './types.ts';

export interface BeaconConfig {
  endpoint?: string;
  cooldownMs?: number;
  maxBeaconsPerSession?: number;
}

export interface Beacon {
  /** Returns true when a dispatch attempt was made (counts toward the session cap). Never throws. */
  send(alert: CanaryAlert): boolean;
}

/**
 * Silent forensic transport: `navigator.sendBeacon` first (survives unload),
 * `fetch(..., {keepalive:true})` fallback. Dedupe is per (vector,target)
 * for `cooldownMs`; total dispatches capped by `maxBeaconsPerSession`.
 */
export function createBeacon(config: BeaconConfig): Beacon {
  const cooldownMs = config.cooldownMs ?? 30_000;
  const max = config.maxBeaconsPerSession ?? 10;
  const lastSent = new Map<string, number>();
  let sent = 0;

  return {
    send(alert: CanaryAlert): boolean {
      const endpoint = config.endpoint;
      if (!endpoint || sent >= max) return false;
      const now = Date.now();
      const key = `${alert.vector}:${alert.target}`;
      const prev = lastSent.get(key);
      if (prev !== undefined && now - prev < cooldownMs) return false;
      lastSent.set(key, now);
      sent += 1;

      try {
        const body = JSON.stringify(alert);
        let delivered = false;
        try {
          delivered = !!globalThis.navigator?.sendBeacon?.(
            endpoint,
            new Blob([body], { type: 'application/json' }),
          );
        } catch {
          delivered = false;
        }
        if (!delivered) {
          try {
            void globalThis.fetch?.(endpoint, {
              method: 'POST',
              keepalive: true,
              headers: { 'Content-Type': 'application/json' },
              body,
            }).catch(() => {});
          } catch {
            /* fetch unavailable/blocked — alert already counted, stay silent */
          }
        }
      } catch {
        /* serialization/transport failure must never reach the host page */
      }
      return true;
    },
  };
}
