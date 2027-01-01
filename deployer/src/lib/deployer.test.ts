import { describe, expect, it, vi } from 'vitest';
import { createInitPoller } from './initPoller';
import { buildProxyGuides } from './proxyGuides';
import type { BundleInspection, DebInspection } from './types';
import {
  isPrivateIpv4,
  isSafeHttpUrl,
  isValidPublicDomain,
  normalizePublicUrl,
  validateFilesArch,
  validateLanBindIp,
  validatePassword,
  validateUrlForMode,
} from './validate';

describe('deployer frontend validation & guides', () => {
  it('validates password minimum length', () => {
    expect(validatePassword('short123')).not.toBeNull();
    expect(validatePassword('StrongPass123!')).toBeNull();
  });

  it('validates public domains and private ipv4', () => {
    expect(isValidPublicDomain('chat.example.org')).toBe(true);
    expect(isValidPublicDomain('192.168.1.10')).toBe(false);
    expect(isValidPublicDomain('localhost')).toBe(false);
    expect(isPrivateIpv4('192.168.1.10')).toBe(true);
    expect(isPrivateIpv4('8.8.8.8')).toBe(false);
  });

  it('normalizes urls and enforces mode rules', () => {
    expect(normalizePublicUrl('chat.example.org/')).toBe('https://chat.example.org');
    expect(validateUrlForMode('https://chat.example.org', 'auto_caddy', '')).toBeNull();
    expect(validateUrlForMode('http://192.168.1.50:6088', 'auto_caddy', '')).not.toBeNull();
    expect(validateUrlForMode('http://192.168.1.50:6088', 'lan_direct', '192.168.1.50', 6088)).toBeNull();
    expect(validateUrlForMode('http://192.168.1.50', 'lan_direct', '192.168.1.50', 6088)).not.toBeNull();
    expect(validateLanBindIp('lan_direct', '127.0.0.1')).not.toBeNull();
    expect(validateLanBindIp('lan_direct', '192.168.3.20')).toBeNull();
    expect(validateLanBindIp('local_reverse_proxy', '127.0.0.1')).toBeNull();
    expect(isSafeHttpUrl('https://chat.example.org')).toBe(true);
    expect(isSafeHttpUrl('javascript:alert(1)')).toBe(false);
  });

  it('blocks mismatched bundle and deb architectures', () => {
    const bundle: BundleInspection = {
      path: '/tmp/Chime-2.7.0-linux-arm64.tar.gz',
      fileName: 'Chime-2.7.0-linux-arm64.tar.gz',
      sizeBytes: 1000,
      sha256: 'a'.repeat(64),
      sidecarSha256Path: null,
      sidecarSha256Matched: null,
      kind: 'full',
      version: '2.7.0',
      arch: 'arm64',
      hasCaddy: true,
      hasMacCompose: true,
    };
    const deb: DebInspection = {
      path: '/tmp/client_amd64.deb',
      fileName: 'client_amd64.deb',
      sizeBytes: 500,
      sha256: 'b'.repeat(64),
      packageName: 'client',
      version: '4.1.0',
      arch: 'amd64',
      verifiedRemotelyRequired: false,
    };
    expect(validateFilesArch('aarch64', bundle, deb)).not.toBeNull();
    expect(validateFilesArch('aarch64', bundle, { ...deb, arch: 'arm64' })).toBeNull();
  });

  it('builds proxy guide cards with custom domain and port', () => {
    const cards = buildProxyGuides('local_reverse_proxy', 'https://chat.example.org', 6090, 'chime-gateway', 'proxy');
    expect(cards.length).toBe(3);
    expect(cards[0].items.some((i) => i.value === 'http://127.0.0.1:6090')).toBe(true);
    expect(cards[2].nginxSnippet).toContain('proxy_pass http://127.0.0.1:6090;');
  });

  it('runs init poller serially without concurrent re-entrancy and stops on ready or stop()', async () => {
    vi.useFakeTimers();
    let active = 0;
    let maxActive = 0;
    const seen: number[] = [];

    const poller = createInitPoller({
      intervalMs: 6000,
      poll: async (attempt) => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 1000));
        active -= 1;
        seen.push(attempt);
        return {
          ready: attempt >= 2,
          attempts: attempt,
          message: attempt >= 2 ? 'ok' : 'waiting',
        };
      },
      onUpdate: () => {},
    });

    poller.start();
    // 尝试在 inFlight 期间重入，必须被忽略
    poller.triggerNow();
    await vi.advanceTimersByTimeAsync(1000);
    expect(seen).toEqual([1]);
    expect(maxActive).toBe(1);

    // 6 秒后自动执行第 2 次，遇到 ready: true 后停止
    await vi.advanceTimersByTimeAsync(7000);
    expect(seen).toEqual([1, 2]);
    expect(maxActive).toBe(1);

    // 后续不应再触发
    await vi.advanceTimersByTimeAsync(20000);
    expect(seen).toEqual([1, 2]);

    // stop() 后不再执行
    const seen2: number[] = [];
    const poller2 = createInitPoller({
      intervalMs: 6000,
      poll: async (attempt) => {
        seen2.push(attempt);
        return { ready: false, attempts: attempt, message: 'waiting' };
      },
      onUpdate: () => {},
    });
    poller2.start();
    await vi.advanceTimersByTimeAsync(10);
    poller2.stop();
    await vi.advanceTimersByTimeAsync(20000);
    expect(seen2).toEqual([1]);

    vi.useRealTimers();
  });
});
