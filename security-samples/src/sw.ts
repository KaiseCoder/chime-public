/// <reference lib="webworker" />
import { clientsClaim } from 'workbox-core';
import { ExpirationPlugin } from 'workbox-expiration';
import {
  addRoute,
  cleanupOutdatedCaches,
  matchPrecache,
  precache,
} from 'workbox-precaching';
import { NavigationRoute, registerRoute } from 'workbox-routing';
import { CacheFirst, NetworkFirst } from 'workbox-strategies';

type PrecacheManifestEntry = { url: string; revision: string | null } | string;

interface SwNavigatorBadge {
  setAppBadge?: (count?: number) => Promise<void>;
  clearAppBadge?: () => Promise<void>;
}

interface ChimePushPayload {
  title?: string;
  body?: string;
  chat?: string;
  chat_name?: string;
  url?: string;
  tag?: string;
  badge?: number;
  ts?: number;
  is_test?: boolean;
}

declare const self: ServiceWorkerGlobalScope & {
  __WB_MANIFEST: PrecacheManifestEntry[];
};

self.skipWaiting();
clientsClaim();

// 1. 仅预缓存静态外壳资源（严格排除大体积按需 chunk 与 /api/* 私密数据）
// 注意：必须保留字面量 self.__WB_MANIFEST 供 Workbox injectManifest 编译期精准注入；
// 先调用 precache() 装载清单，把 NavigationRoute 注册在 addRoute() 之前，避免 PrecacheRoute
// 以 CacheFirst 抢先拦截 `/` 导航导致发版后停留在旧版 index.html。
cleanupOutdatedCaches();
precache(self.__WB_MANIFEST);

// 2. SPA 导航优先注册（在线优先拉取最新 HTML，3s 超时或离线自动兜底预缓存外壳；统一归一化键名防缓存 ?chat= 参数）
const navNetworkFirst = new NetworkFirst({
  cacheName: 'chime-nav-shell',
  networkTimeoutSeconds: 3,
  plugins: [
    {
      cacheKeyWillBeUsed: async () => new Request('/index.html'),
    },
  ],
});
registerRoute(
  new NavigationRoute(
    async (opts) => {
      try {
        const resp = await navNetworkFirst.handle(opts);
        if (resp && resp.ok) return resp;
      } catch {
        // 离线或弱网超时时回退预缓存外壳
      }
      const cached = await matchPrecache('/index.html');
      return cached || Response.error();
    },
    {
      denylist: [/^\/api\//, /^\/desk\//],
    }
  )
);

// 3. 静态外壳预缓存路由（注册在 NavigationRoute 之后，仅命中 JS/CSS/图标等带哈希静态资源）
addRoute();

// 4. 自托管开源字体（CacheFirst 长缓存）
registerRoute(
  ({ url }) => url.origin === self.location.origin && /^\/fonts\/.*\.(?:woff2|css)$/.test(url.pathname),
  new CacheFirst({
    cacheName: 'chime-static-fonts',
    plugins: [
      new ExpirationPlugin({
        maxEntries: 260,
        maxAgeSeconds: 60 * 60 * 24 * 365,
      }),
    ],
  })
);

// 5. 静态内置表情图（CacheFirst）
registerRoute(
  ({ url }) => url.origin === self.location.origin && /^\/api\/static_emoji\/.*\.png$/.test(url.pathname),
  new CacheFirst({
    cacheName: 'chime-static-emojis',
    plugins: [
      new ExpirationPlugin({
        maxEntries: 200,
        maxAgeSeconds: 60 * 60 * 24 * 30,
      }),
    ],
  })
);

// 6. 隐私隔离边界：/api/* 与 /desk/* 不注册任何 SW 缓存路由（直接交由浏览器原生网络与 HTTP 缓存处理，
//    既保证 0 字节进入 SW 离线缓存，又免去每次加载头像/媒体都唤醒 SW 线程中转的额外开销）

export function sanitizeInternalUrl(raw?: string, origin: string = self.location.origin): string {
  const s = (raw || '/').trim();
  if (!s.startsWith('/') || s.startsWith('//') || s.includes('\\')) {
    return '/';
  }
  try {
    const parsed = new URL(s, origin);
    if (parsed.origin !== origin) {
      return '/';
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return '/';
  }
}

// 7. 标准 W3C Web Push 接收（兼容 iOS 16.4+ PWA / macOS Safari / Chrome / Edge / Firefox）
// 注意：Apple Web Push 策略要求每次 push 都必须调用 showNotification，否则连续静默会吊销订阅
self.addEventListener('push', (event: PushEvent) => {
  event.waitUntil(
    (async () => {
      let data: ChimePushPayload = {};
      if (event.data) {
        try {
          data = event.data.json() as ChimePushPayload;
        } catch {
          try {
            data = { body: event.data.text() };
          } catch {
            data = {};
          }
        }
      }

      const title = (data.title || 'Chime 新消息').slice(0, 80);
      const body = (data.body || '收到一条新消息，点击查看').slice(0, 240);
      const safeUrl = sanitizeInternalUrl(data.url);
      const tag = (data.tag || (data.chat ? `chime-chat-${data.chat}` : 'chime-notify')).slice(0, 64);

      const navBadge = self.navigator as unknown as SwNavigatorBadge;
      if (typeof data.badge === 'number' && data.badge > 0 && navBadge?.setAppBadge) {
        try {
          await navBadge.setAppBadge(data.badge);
        } catch {
          // ignore
        }
      }

      const clients = await self.clients.matchAll({
        type: 'window',
        includeUncontrolled: true,
      });
      const hasFocused = clients.some(
        (c) => (c as WindowClient).focused && (c as WindowClient).visibilityState === 'visible'
      );

      await self.registration.showNotification(title, {
        body,
        icon: '/icon-192.png',
        badge: '/icon-192.png',
        tag,
        silent: hasFocused && !data.is_test,
        data: {
          url: safeUrl,
          chat: data.chat || '',
          chat_name: data.chat_name || '',
        },
      });
    })()
  );
});

// 8. 点击系统通知直达对应会话（优先聚焦已有窗口无缝切换，避免整页重载）
self.addEventListener('notificationclick', (event: NotificationEvent) => {
  event.notification.close();
  const payload = (event.notification.data || {}) as {
    url?: string;
    chat?: string;
    chat_name?: string;
  };
  const targetUrl = sanitizeInternalUrl(payload.url);
  const chat = typeof payload.chat === 'string' ? payload.chat : '';
  const chatName = typeof payload.chat_name === 'string' ? payload.chat_name : '';

  event.waitUntil(
    (async () => {
      const list = await self.clients.matchAll({
        type: 'window',
        includeUncontrolled: true,
      });
      for (const client of list) {
        const win = client as WindowClient;
        if (win.url.startsWith(self.location.origin)) {
          try {
            await win.focus();
          } catch {
            // ignore
          }
          if (chat) {
            win.postMessage({
              type: 'chime-open-chat',
              chat,
              chat_name: chatName,
            });
          }
          return;
        }
      }
      await self.clients.openWindow(targetUrl);
    })()
  );
});
