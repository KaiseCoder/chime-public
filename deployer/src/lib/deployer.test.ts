import { describe, expect, it } from 'vitest';
import { buildProxyGuides } from './proxyGuides';
import type { BundleInspection, DebInspection } from './types';
import {
  isPrivateIpv4,
  isSafeHttpUrl,
  isValidPublicDomain,
  normalizePublicUrl,
  validateFilesArch,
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
    expect(validateUrlForMode('http://192.168.1.50:6088', 'lan_direct', '192.168.1.50')).toBeNull();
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
});
