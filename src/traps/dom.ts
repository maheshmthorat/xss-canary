import type { CanaryTrigger, DomTrapOptions } from '../types.ts';

/** Runtime constructors aren't members of the `Window` TS interface. */
type WinCtors = Window & {
  HTMLInputElement: typeof HTMLInputElement;
  HTMLAnchorElement: typeof HTMLAnchorElement;
  MutationObserver: typeof MutationObserver;
};

/**
 * Inject inert, off-screen decoy inputs/links inside an `aria-hidden`
 * container (screen readers, keyboards, autofill and password managers
 * ignore it) and watch it three ways:
 * - property getters for `.value` / `.href` fire `dom_scrape`
 *   (catches `querySelectorAll('input[type="hidden"]')` harvesters),
 * - a `MutationObserver` (attributes/childList/characterData) fires
 *   `dom_mutation` when scrapers tamper with or harvest the nodes.
 * Getter traps delegate to the native prototype descriptor, so returned
 * values are exactly what an untrapped element would give.
 */
export function installDomTraps(
  win: Window,
  opts: Required<Pick<DomTrapOptions, 'decoyInputs' | 'decoyLinks'>> & { token: string },
  trigger: CanaryTrigger,
): () => void {
  const w = win as WinCtors;
  const doc = win.document;
  const parent = doc.body ?? doc.documentElement;
  if (!parent) return () => undefined;

  const container = doc.createElement('div');
  container.setAttribute('aria-hidden', 'true');
  container.setAttribute('data-canary', 'xss-canary');
  for (const a of ['data-nosnippet', 'inert']) container.setAttribute(a, '');
  container.style.cssText = 'position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden';

  const trapProp = (el: Element, proto: object, prop: string, target: string): void => {
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc?.get) return;
    try {
      Object.defineProperty(el, prop, {
        configurable: true,
        get() {
          trigger({ vector: 'dom_scrape', target });
          return desc.get!.call(el);
        },
      });
    } catch {
      /* element locked down — observer/click traps still cover it */
    }
  };

  for (const name of opts.decoyInputs) {
    const input = doc.createElement('input');
    input.setAttribute('type', 'hidden');
    input.setAttribute('name', name);
    input.setAttribute('value', `${name}_canary_${opts.token.slice(0, 8)}`);
    input.setAttribute('tabindex', '-1');
    trapProp(input, w.HTMLInputElement.prototype, 'value', `input[name="${name}"]`);
    container.appendChild(input);
  }

  for (const href of opts.decoyLinks) {
    const link = doc.createElement('a');
    link.setAttribute('href', href);
    link.setAttribute('rel', 'nofollow');
    link.setAttribute('tabindex', '-1');
    link.textContent = href.split('/').pop() || href;
    trapProp(link, w.HTMLAnchorElement.prototype, 'href', `a[href="${href}"]`);
    container.appendChild(link);
  }

  parent.appendChild(container);

  const observer = new w.MutationObserver((mutations) => {
    for (const m of mutations) {
      const el = (
        (m.target as Element).nodeType === 1
          ? m.target
          : ((m.target as unknown as { parentElement?: Element }).parentElement ?? m.target)
      ) as Element;
      const tag = (el.tagName ?? 'node').toLowerCase();
      const name = el.getAttribute?.('name');
      const href = el.getAttribute?.('href');
      const target = name
        ? `${tag}[name="${name}"]`
        : href
          ? `${tag}[href="${href}"]`
          : el.id
            ? `${tag}#${el.id}`
            : tag;
      trigger({ vector: 'dom_mutation', target, detail: m.type });
    }
  });
  observer.observe(container, { attributes: true, childList: true, subtree: true, characterData: true });

  return () => {
    try {
      observer.disconnect();
      container.parentNode?.removeChild(container);
    } catch {
      /* already gone */
    }
  };
}
