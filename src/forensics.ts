import type { AlertOrigin } from './types.ts';

/** Random 16-char hex token (correlation id / fake-credential suffix). Not a secret. */
export function generateToken(): string {
  try {
    return [...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return '0'.repeat(16);
  }
}

export interface StackFrame {
  raw: string;
  scriptUrl?: string;
  line?: number;
  column?: number;
}

const EXT_URL_RE = /((?:chrome-extension|moz-extension|safari-web-extension):\/\/[^\s()'\"]+)/;

/**
 * Parse a V8 (Chrome/Node) or SpiderMonkey/JavaScriptCore stack string.
 * Handles `at fn (url:line:col)`, `fn@url:line:col` (Firefox/Safari),
 * bare `at url:line:col`, and location-less frames.
 */
export function parseStack(stack: string): StackFrame[] {
  const frames: StackFrame[] = [];
  for (const lineText of stack.split('\n').slice(1)) {
    const raw = lineText.trim();
    if (!raw) continue;
    let scriptUrl: string | undefined;
    let line: number | undefined;
    let column: number | undefined;
    const m = raw.match(/[\s@(]\(?([^\s()]+):(\d+):(\d+)\)?\s*$/);
    if (m) {
      scriptUrl = m[1];
      line = Number(m[2]);
      column = Number(m[3]);
    }
    frames.push({ raw, scriptUrl, line, column });
  }
  return frames;
}

/**
 * Classify the top frame's origin. Extension frames win even when nested
 * inside `eval` wrappers; the first frame with a determinable origin decides.
 */
export function extractOrigin(frames: readonly StackFrame[]): AlertOrigin {
  for (const frame of frames) {
    const extUrl = frame.raw.match(EXT_URL_RE)?.[1];
    if (extUrl) {
      const scriptUrl = frame.scriptUrl?.startsWith(extUrl.slice(0, extUrl.indexOf(':')))
        ? frame.scriptUrl
        : extUrl;
      return { type: 'extension', extensionId: extUrl.split('/')[2], scriptUrl };
    }
    const loc = frame.scriptUrl;
    if (loc && /^https?:\/\//.test(loc)) return { type: 'script', scriptUrl: loc };
    if (!loc || loc.includes('<anonymous>') || loc.includes('eval') || loc.startsWith('<')) {
      return { type: 'inline' };
    }
    return { type: 'script', scriptUrl: loc };
  }
  return { type: 'unknown' };
}

/**
 * Capture the current stack, strip internal frames, and classify the origin.
 * `skip` counts frames above the caller (capture → trigger → trap → caller = 3;
 * traps reporting through a helper pass 4).
 */
export function captureForensics(skip = 3): { origin: AlertOrigin; stack: string[] } {
  const frames = parseStack(new Error().stack ?? '').slice(skip);
  return { origin: extractOrigin(frames), stack: frames.slice(0, 8).map((f) => f.raw) };
}
