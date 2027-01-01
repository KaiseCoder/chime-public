import type { BundleInspection, DebInspection, ProxyMode } from './types';

export function normalizeArch(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (s === 'x86_64' || s === 'amd64' || s === 'x64') return 'amd64';
  if (s === 'aarch64' || s === 'arm64') return 'arm64';
  return s;
}

export function isValidPublicDomain(domain: string): boolean {
  const d = domain.trim().toLowerCase();
  if (d.length < 3 || d.length > 253) return false;
  if (d === 'localhost' || d.endsWith('.localhost') || d === 'example.com' || d.endsWith('.example.com') || d.endsWith('.local')) {
    return false;
  }
  if (/^\d+(\.\d+)+$/.test(d)) return false;
  const labels = d.split('.');
  if (labels.length < 2) return false;
  return labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
  );
}

export function isPrivateIpv4(ip: string): boolean {
  const m = ip.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b, c, d] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if ([a, b, c, d].some((n) => n > 255)) return false;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 127 && b === 0 && c === 0 && d === 1)
  );
}

export function normalizePublicUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

export function extractDomainFromUrl(raw: string): string {
  const normalized = normalizePublicUrl(raw);
  const rest = normalized.replace(/^https?:\/\//i, '');
  const authority = rest.split('/')[0] ?? '';
  return authority.split(':')[0]?.toLowerCase() ?? '';
}

export function validatePassword(pw: string): string | null {
  if (pw.length < 12) return `密码至少需要 12 位（当前 ${pw.length} 位）`;
  if (/[\r\n\0]/.test(pw)) return '密码不能包含换行符';
  return null;
}

export function validateLanBindIp(mode: ProxyMode, lanBindIp: string): string | null {
  if (mode !== 'lan_direct') return null;
  if (!isPrivateIpv4(lanBindIp) || lanBindIp.trim() === '127.0.0.1') {
    return '局域网直连需要选择或填写有效的内网 IPv4（不能是 127.0.0.1）';
  }
  return null;
}

export function validateUrlForMode(
  rawUrl: string,
  mode: ProxyMode,
  _lanBindIp = '',
  bindPort = 6088,
): string | null {
  const normalized = normalizePublicUrl(rawUrl);
  if (!normalized) return '请填写访问地址（域名或内网地址）';
  if (/\s/.test(normalized)) return '访问地址不能包含空格';
  const domain = extractDomainFromUrl(normalized);
  if (!domain || domain === 'chat.example.com' || domain === 'example.com') {
    return '请填写你自己的真实域名或内网 IP';
  }
  if (mode === 'auto_caddy') {
    if (!normalized.toLowerCase().startsWith('https://')) {
      return '自动 HTTPS 模式要求使用 https:// 域名';
    }
    if (!isValidPublicDomain(domain)) {
      return '自动 HTTPS 模式需要真实公网域名（不能是 IP 或 localhost）';
    }
  }
  if (mode === 'lan_direct') {
    const authority = normalized.replace(/^https?:\/\//i, '').split('/')[0] ?? '';
    if (bindPort !== 80 && !/:\d+$/.test(authority)) {
      return `局域网直连请带上端口，例如 http://${domain}:${bindPort}`;
    }
  }
  return null;
}

export function validateFilesArch(
  targetArch: string,
  bundle: BundleInspection | null,
  deb: DebInspection | null,
): string | null {
  const t = normalizeArch(targetArch);
  if (!bundle || !deb) return null;
  const b = normalizeArch(bundle.arch);
  const d = normalizeArch(deb.arch);
  if (bundle.kind !== 'full') {
    return '首次部署必须选择全量部署包（Chime-<版本号>-linux-*.tar.gz），不能使用升级包';
  }
  if (b !== 'unknown' && b !== t) {
    return `离线包架构（${bundle.arch}）与服务器架构（${targetArch}）不一致，请更换对应架构包`;
  }
  if (d !== 'unknown' && d !== 'all' && d !== t) {
    return `客户端 .deb 架构（${deb.arch}）与服务器架构（${targetArch}）不一致，请下载 ${t} 版 .deb`;
  }
  return null;
}

export function generateStrongPassword(length = 16): string {
  const chars = 'WABCDEFGHJKLMNPQRSTUVYZwabcdefghijkmnopqrstuvyz23456789!@#%^*_-';
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => chars[b % chars.length]).join('');
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function isSafeHttpUrl(url: string): boolean {
  return /^https?:\/\/[^\s]+$/i.test(url.trim());
}
