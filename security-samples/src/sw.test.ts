import { beforeAll, describe, expect, it, vi } from 'vitest';

interface CapturedRoute {
  matcher: unknown;
  handler: unknown;
}

const capturedRoutes: CapturedRoute[] = [];
const capturedNavOptions: Array<{ denylist?: RegExp[] }> = [];

vi.mock('workbox-core', () => ({
  clientsClaim: vi.fn(),
}));

vi.mock('workbox-expiration', () => ({
  ExpirationPlugin: class {
    constructor(public config: Record<string, unknown>) {}
  },
}));

vi.mock('workbox-precaching', () => ({
  cleanupOutdatedCaches: vi.fn(),
  precache: vi.fn(),
  addRoute: vi.fn(),
  matchPrecache: vi.fn(),
}));

vi.mock('workbox-strategies', () => ({
  CacheFirst: class {
    constructor(public config: Record<string, unknown>) {}
  },
  NetworkFirst: class {
    constructor(public config: Record<string, unknown>) {}
    async handle() {
      return new Response('ok', { status: 200 });
    }
  },
}));

vi.mock('workbox-routing', () => ({
  NavigationRoute: class {
    constructor(
      public handler: unknown,
      public options?: { denylist?: RegExp[] }
    ) {
      if (options) {
        capturedNavOptions.push(options);
      }
    }
  },
  registerRoute: vi.fn((matcher: unknown, handler?: unknown) => {
    capturedRoutes.push({ matcher, handler });
  }),
}));

const ORIGIN = 'https://chat.example.com';

let sanitizeInternalUrl: (raw?: string, origin?: string) => string;

beforeAll(async () => {
  (globalThis as unknown as Record<string, unknown>).self = {
    location: { origin: ORIGIN },
    __WB_MANIFEST: [],
    skipWaiting: vi.fn(),
    addEventListener: vi.fn(),
    clients: {
      matchAll: vi.fn(async () => []),
      openWindow: vi.fn(async () => null),
    },
    registration: {
      showNotification: vi.fn(async () => undefined),
    },
    navigator: {},
  };

  const mod = await import('./sw');
  sanitizeInternalUrl = mod.sanitizeInternalUrl;
});

function matchesAnyCacheRoute(urlStr: string): boolean {
  const url = new URL(urlStr);
  for (const entry of capturedRoutes) {
    if (typeof entry.matcher === 'function') {
      const matched = (entry.matcher as (ctx: { url: URL }) => boolean)({ url });
      if (matched) return true;
    }
  }
  return false;
}

describe('sw.ts (PWA 缓存隔离边界与通知跳转校验)', () => {
  it('excludes /api/* and /desk/* from NavigationRoute cache', () => {
    expect(capturedNavOptions.length).toBeGreaterThan(0);
    const denylist = capturedNavOptions[0].denylist ?? [];

    for (const path of ['/api/messages', '/api/file', '/api/ws', '/desk/', '/desk/vnc']) {
      expect(denylist.some((re) => re.test(path))).toBe(true);
    }
    expect(denylist.some((re) => re.test('/'))).toBe(false);
  });

  it('never registers runtime SW cache routes for private API endpoints', () => {
    const privateEndpoints = [
      `${ORIGIN}/api/messages?chat=demo_01`,
      `${ORIGIN}/api/chats`,
      `${ORIGIN}/api/media?id=123`,
      `${ORIGIN}/api/file?name=report.pdf`,
      `${ORIGIN}/api/file_preview?name=report.docx`,
      `${ORIGIN}/api/sessions`,
      `${ORIGIN}/api/me`,
      `${ORIGIN}/api/x`,
      `${ORIGIN}/api/e2e/handshake`,
      `${ORIGIN}/api/avatar?u=demo_01`,
      `${ORIGIN}/desk/index.html`,
    ];

    for (const url of privateEndpoints) {
      expect(matchesAnyCacheRoute(url), `unexpected cache match for ${url}`).toBe(false);
    }
  });

  it('caches only same-origin static fonts and built-in emoji PNGs', () => {
    expect(matchesAnyCacheRoute(`${ORIGIN}/fonts/inter.css`)).toBe(true);
    expect(matchesAnyCacheRoute(`${ORIGIN}/fonts/noto/subset-0.woff2`)).toBe(true);
    expect(matchesAnyCacheRoute(`${ORIGIN}/api/static_emoji/smile.png`)).toBe(true);

    // 跨源请求即使路径相同也不能命中缓存路由
    expect(matchesAnyCacheRoute('https://other.example/fonts/inter.css')).toBe(false);
    expect(matchesAnyCacheRoute('https://other.example/api/static_emoji/smile.png')).toBe(false);
    // 非静态 PNG 扩展名不能命中
    expect(matchesAnyCacheRoute(`${ORIGIN}/api/static_emoji/smile.svg`)).toBe(false);
  });

  it('sanitizes notification click target URLs against open redirect and script injection', () => {
    expect(sanitizeInternalUrl('/', ORIGIN)).toBe('/');
    expect(sanitizeInternalUrl('/?chat=demo_01', ORIGIN)).toBe('/?chat=demo_01');
    expect(sanitizeInternalUrl('/settings#notifications', ORIGIN)).toBe('/settings#notifications');

    const unsafeTargets = [
      '',
      'https://evil.example/phish',
      'http://evil.example/',
      '//evil.example/phish',
      '///evil.example',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      '/\\evil.example',
      '\\evil.example',
    ];

    for (const target of unsafeTargets) {
      expect(sanitizeInternalUrl(target, ORIGIN), `failed to sanitize ${target}`).toBe('/');
    }
  });
});
