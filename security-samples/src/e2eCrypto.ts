// 真端到端应用层加密引擎（Chime E2E v1）
// 与后端 Rust ring 0.17 协议逐字节对齐：
// - PBKDF2-HMAC-SHA256 (210,000 次) -> 不可导出 CryptoKey（仅存 IndexedDB 句柄，明文口令永不落盘、永不过公网/CDN）
// - 双向 HMAC 认证的临时 ECDH P-256 握手（前向保密 + 免疫 Cloudflare 主动 MITM 篡改公钥）
// - 统一二进制密文信封（POST /api/x）+ 加密二进制 WSS + 确定性会话标识 URL 短令牌（保留浏览器 7 天缓存）

export type E2eMode = 'off' | 'auto' | 'psk';

export const E2E_VERSION = 1;
export const E2E_PBKDF2_SALT = 'chime-e2e-v1-pbkdf2-salt';
export const E2E_PBKDF2_ITERS = 210_000;
export const E2E_AUTO_HKDF_SALT = 'chime-e2e-auto-v1-hkdf-salt';
const PEER_TOKEN_PREFIX = 't1.';
const PEER_TOKEN_AAD = 'chime-peer-v1';
const TOK_BOX_AAD_PREFIX = 'chime-tok-box-v1|';

export function isWebCryptoAvailable(): boolean {
  return Boolean(globalThis.crypto && globalThis.crypto.subtle);
}

const IDB_NAME = 'chime_e2e_v1';
const IDB_STORE = 'keys';
const IDB_KEY_ID = 'psk_v1';

const te = new TextEncoder();
const td = new TextDecoder();

export function utf8(s: string): Uint8Array<ArrayBuffer> {
  return te.encode(s) as Uint8Array<ArrayBuffer>;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(new ArrayBuffer(total));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(b64u: string): Uint8Array<ArrayBuffer> {
  const s = b64u.trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (s.length % 4)) % 4;
  const bin = atob(s + '='.repeat(padLen));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function i64ToBeBytes(n: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigInt64(0, BigInt(Math.trunc(n)), false);
  return new Uint8Array(buf);
}

export function u64ToBeBytes(n: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, BigInt(Math.max(0, Math.trunc(n))), false);
  return new Uint8Array(buf);
}

export function bytesToU64Be(bytes: Uint8Array, offset = 0): number {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  return Number(dv.getBigUint64(0, false));
}

function getSubtle(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error('端到端加密需要在 HTTPS 或 localhost 安全上下文下使用');
  }
  return c.subtle;
}

function getRandomBytes(len: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(len));
  globalThis.crypto.getRandomValues(out);
  return out;
}

export async function derivePskKey(passphrase: string): Promise<CryptoKey> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey('raw', utf8(passphrase), 'PBKDF2', false, ['deriveKey']);
  // 必须显式指定 length: 256（32 字节），精确对齐 Rust ring::pbkdf2 [0u8; 32]
  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: utf8(E2E_PBKDF2_SALT),
      iterations: E2E_PBKDF2_ITERS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify']
  );
}

export async function deriveTokenKeys(
  pskKey: CryptoKey
): Promise<{ tokEncKey: CryptoKey; tokNonceKey: CryptoKey }> {
  const subtle = getSubtle();
  const encRaw = new Uint8Array(
    await subtle.sign('HMAC', pskKey, utf8('chime-e2e-v1-peer-tok-key'))
  );
  const nonceRaw = new Uint8Array(
    await subtle.sign('HMAC', pskKey, utf8('chime-e2e-v1-peer-tok-nonce'))
  );
  try {
    const tokEncKey = await subtle.importKey(
      'raw',
      encRaw,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const tokNonceKey = await subtle.importKey(
      'raw',
      nonceRaw,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign']
    );
    return { tokEncKey, tokNonceKey };
  } finally {
    encRaw.fill(0);
    nonceRaw.fill(0);
  }
}

export async function sealPeerIdWithKeys(
  peerId: string,
  tokEncKey: CryptoKey,
  tokNonceKey: CryptoKey
): Promise<string> {
  const trimmed = peerId.trim();
  if (!trimmed || trimmed.startsWith(PEER_TOKEN_PREFIX)) return trimmed;
  const subtle = getSubtle();
  const plain = utf8(trimmed);
  const mac = new Uint8Array(await subtle.sign('HMAC', tokNonceKey, plain));
  const nonce = new Uint8Array(new ArrayBuffer(12));
  nonce.set(mac.subarray(0, 12));
  const ct = new Uint8Array(
    await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: utf8(PEER_TOKEN_AAD),
        tagLength: 128,
      },
      tokEncKey,
      plain
    )
  );
  return `${PEER_TOKEN_PREFIX}${toBase64Url(concatBytes(nonce, ct))}`;
}

export async function importRawTokenKeys(
  encB64: string,
  nonceB64: string
): Promise<{ tokEncKey: CryptoKey; tokNonceKey: CryptoKey }> {
  const subtle = getSubtle();
  const encRaw = fromBase64Url(encB64);
  const nonceRaw = fromBase64Url(nonceB64);
  if (encRaw.byteLength !== 32 || nonceRaw.byteLength !== 32) {
    encRaw.fill(0);
    nonceRaw.fill(0);
    throw new Error('令牌派生参数长度无效');
  }
  try {
    const tokEncKey = await subtle.importKey(
      'raw',
      encRaw,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    const tokNonceKey = await subtle.importKey(
      'raw',
      nonceRaw,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign']
    );
    return { tokEncKey, tokNonceKey };
  } finally {
    encRaw.fill(0);
    nonceRaw.fill(0);
  }
}

export async function openTokBox(
  tokBoxB64: string,
  kS2c: CryptoKey,
  kid: Uint8Array
): Promise<{ tokEncKey: CryptoKey; tokNonceKey: CryptoKey }> {
  const raw = fromBase64Url(tokBoxB64);
  if (raw.byteLength < 12 + 16 + 2) {
    throw new Error('令牌密文包长度无效');
  }
  const nonce = new Uint8Array(raw.subarray(0, 12));
  const ct = new Uint8Array(raw.subarray(12));
  const aad = concatBytes(utf8(TOK_BOX_AAD_PREFIX), kid);
  const plainBuf = await getSubtle().decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
    kS2c,
    ct
  );
  const parsed = JSON.parse(td.decode(plainBuf)) as { e?: string; n?: string };
  if (!parsed.e || !parsed.n) {
    throw new Error('令牌密文包内容不完整');
  }
  return importRawTokenKeys(parsed.e, parsed.n);
}

export interface HandshakeWireResp {
  ok: boolean;
  v: number;
  mode?: E2eMode;
  kid: string;
  s_pub: string;
  s_nonce: string;
  s_mac: string;
  ttl_secs: number;
  tok_box?: string;
  error?: string;
  code?: string;
}

export interface DerivedChannelKeys {
  kid: Uint8Array<ArrayBuffer>;
  kidB64: string;
  kC2s: CryptoKey;
  kS2c: CryptoKey;
  kWsC2s: CryptoKey;
  kWsS2c: CryptoKey;
  expiresAtMs: number;
}

export async function buildAutoHandshakeClientHello(tsOverride?: number) {
  const subtle = getSubtle();
  const kp = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const cPub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  const cNonce = getRandomBytes(16);
  const ts = tsOverride ?? Math.floor(Date.now() / 1000);
  return {
    privateKey: kp.privateKey,
    cPub,
    cNonce,
    ts,
    reqBody: {
      v: E2E_VERSION,
      c_pub: toBase64Url(cPub),
      c_nonce: toBase64Url(cNonce),
      ts,
      c_mac: '',
    },
  };
}

export async function finishAutoHandshakeFromServerResp(
  clientPrivateKey: CryptoKey,
  cPub: Uint8Array,
  cNonce: Uint8Array,
  resp: HandshakeWireResp
): Promise<{
  channel: DerivedChannelKeys;
  tokenKeys?: { tokEncKey: CryptoKey; tokNonceKey: CryptoKey };
}> {
  if (!resp.ok || resp.v !== E2E_VERSION) {
    throw new Error(resp.error || '加密握手响应无效');
  }
  const subtle = getSubtle();
  const kid = fromBase64Url(resp.kid);
  const sPub = fromBase64Url(resp.s_pub);
  const sNonce = fromBase64Url(resp.s_nonce);
  const sMac = fromBase64Url(resp.s_mac);

  if (
    kid.byteLength !== 16 ||
    sPub.byteLength !== 65 ||
    sPub[0] !== 0x04 ||
    sNonce.byteLength !== 16 ||
    sMac.byteLength !== 32
  ) {
    throw new Error('服务端握手参数格式异常');
  }

  const peerPub = await subtle.importKey(
    'raw',
    sPub,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  const shared = new Uint8Array(
    await subtle.deriveBits({ name: 'ECDH', public: peerPub }, clientPrivateKey, 256)
  );
  const saltKey = await subtle.importKey(
    'raw',
    utf8(E2E_AUTO_HKDF_SALT),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const masterInput = concatBytes(
    utf8('chime-e2e-auto-master-v1|'),
    shared,
    cPub,
    sPub,
    cNonce,
    sNonce,
    kid
  );
  shared.fill(0);

  const masterRaw = new Uint8Array(await subtle.sign('HMAC', saltKey, masterInput));
  masterInput.fill(0);
  let kC2sRaw: Uint8Array<ArrayBuffer> | null = null;
  let kS2cRaw: Uint8Array<ArrayBuffer> | null = null;
  let kWsC2sRaw: Uint8Array<ArrayBuffer> | null = null;
  let kWsS2cRaw: Uint8Array<ArrayBuffer> | null = null;
  try {
    const masterKey = await subtle.importKey(
      'raw',
      masterRaw,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign', 'verify']
    );
    const sMacInput = concatBytes(utf8('chime-hs-auto-s2c-v1|'), kid, cPub, sPub, cNonce, sNonce);
    const sMacOk = await subtle.verify('HMAC', masterKey, sMac, sMacInput);
    if (!sMacOk) {
      throw new Error('安全握手确认校验失败，请重试');
    }

    kC2sRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('c2s-http-v1')));
    kS2cRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('s2c-http-v1')));
    kWsC2sRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('c2s-ws-v1')));
    kWsS2cRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('s2c-ws-v1')));

    const [kC2s, kS2c, kWsC2s, kWsS2c] = await Promise.all([
      subtle.importKey('raw', kC2sRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']),
      subtle.importKey('raw', kS2cRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']),
      subtle.importKey('raw', kWsC2sRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']),
      subtle.importKey('raw', kWsS2cRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']),
    ]);

    const channel: DerivedChannelKeys = {
      kid,
      kidB64: resp.kid,
      kC2s,
      kS2c,
      kWsC2s,
      kWsS2c,
      expiresAtMs: Date.now() + Math.max(30, resp.ttl_secs - 15) * 1000,
    };
    const tokenKeys = resp.tok_box ? await openTokBox(resp.tok_box, kS2c, kid) : undefined;
    return { channel, tokenKeys };
  } finally {
    masterRaw.fill(0);
    kC2sRaw?.fill(0);
    kS2cRaw?.fill(0);
    kWsC2sRaw?.fill(0);
    kWsS2cRaw?.fill(0);
  }
}

export async function buildHandshakeClientHello(pskKey: CryptoKey, tsOverride?: number) {
  const subtle = getSubtle();
  const kp = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const cPub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  const cNonce = getRandomBytes(16);
  const ts = tsOverride ?? Math.floor(Date.now() / 1000);
  const macInput = concatBytes(utf8('chime-hs-c2s-v1|'), cPub, cNonce, i64ToBeBytes(ts));
  const cMac = new Uint8Array(await subtle.sign('HMAC', pskKey, macInput));
  return {
    privateKey: kp.privateKey,
    cPub,
    cNonce,
    ts,
    reqBody: {
      v: E2E_VERSION,
      c_pub: toBase64Url(cPub),
      c_nonce: toBase64Url(cNonce),
      ts,
      c_mac: toBase64Url(cMac),
    },
  };
}

export async function finishHandshakeFromServerResp(
  pskKey: CryptoKey,
  clientPrivateKey: CryptoKey,
  cPub: Uint8Array,
  cNonce: Uint8Array,
  resp: HandshakeWireResp
): Promise<DerivedChannelKeys> {
  if (!resp.ok || resp.v !== E2E_VERSION) {
    throw new Error(resp.error || '端到端加密握手响应无效');
  }
  const subtle = getSubtle();
  const kid = fromBase64Url(resp.kid);
  const sPub = fromBase64Url(resp.s_pub);
  const sNonce = fromBase64Url(resp.s_nonce);
  const sMac = fromBase64Url(resp.s_mac);

  if (kid.byteLength !== 16 || sPub.byteLength !== 65 || sPub[0] !== 0x04 || sNonce.byteLength !== 16 || sMac.byteLength !== 32) {
    throw new Error('服务端握手参数格式异常');
  }

  // 先用 PSK 常量时间验签 s_mac，彻底拦截 Cloudflare / 中间人主动替换服务端 ECDH 公钥
  const sMacInput = concatBytes(utf8('chime-hs-s2c-v1|'), kid, cPub, sPub, cNonce, sNonce);
  const sMacOk = await subtle.verify('HMAC', pskKey, sMac, sMacInput);
  if (!sMacOk) {
    throw new Error('安全告警：服务端握手签章校验失败，疑似传输链路被篡改');
  }

  const peerPub = await subtle.importKey(
    'raw',
    sPub,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  const shared = new Uint8Array(
    await subtle.deriveBits({ name: 'ECDH', public: peerPub }, clientPrivateKey, 256)
  );
  const masterInput = concatBytes(utf8('chime-e2e-master-v1|'), shared, cNonce, sNonce, kid);
  shared.fill(0);

  const masterRaw = new Uint8Array(await subtle.sign('HMAC', pskKey, masterInput));
  masterInput.fill(0);
  let kC2sRaw: Uint8Array<ArrayBuffer> | null = null;
  let kS2cRaw: Uint8Array<ArrayBuffer> | null = null;
  let kWsC2sRaw: Uint8Array<ArrayBuffer> | null = null;
  let kWsS2cRaw: Uint8Array<ArrayBuffer> | null = null;
  try {
    const masterKey = await subtle.importKey(
      'raw',
      masterRaw,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign']
    );
    kC2sRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('c2s-http-v1')));
    kS2cRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('s2c-http-v1')));
    kWsC2sRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('c2s-ws-v1')));
    kWsS2cRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('s2c-ws-v1')));

    const [kC2s, kS2c, kWsC2s, kWsS2c] = await Promise.all([
      subtle.importKey('raw', kC2sRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']),
      subtle.importKey('raw', kS2cRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']),
      subtle.importKey('raw', kWsC2sRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']),
      subtle.importKey('raw', kWsS2cRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt']),
    ]);

    return {
      kid,
      kidB64: resp.kid,
      kC2s,
      kS2c,
      kWsC2s,
      kWsS2c,
      expiresAtMs: Date.now() + Math.max(30, resp.ttl_secs - 15) * 1000,
    };
  } finally {
    masterRaw.fill(0);
    kC2sRaw?.fill(0);
    kS2cRaw?.fill(0);
    kWsC2sRaw?.fill(0);
    kWsS2cRaw?.fill(0);
  }
}

export async function sealHttpEnvelopeBytes(
  kid: Uint8Array,
  kC2s: CryptoKey,
  seq: number,
  method: string,
  path: string,
  bodyObj?: unknown
): Promise<{ frame: Uint8Array<ArrayBuffer>; headerPrefix: Uint8Array<ArrayBuffer> }> {
  const subtle = getSubtle();
  const headerPrefix = concatBytes(new Uint8Array([E2E_VERSION]), kid, u64ToBeBytes(seq));
  const nonce = getRandomBytes(12);
  const aad = concatBytes(headerPrefix, utf8('req'));
  const innerObj: Record<string, unknown> = { m: method.toUpperCase(), p: path };
  if (bodyObj !== undefined) {
    innerObj.b = bodyObj;
  }
  const pt = utf8(JSON.stringify(innerObj));
  const ct = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      kC2s,
      pt
    )
  );
  return {
    frame: concatBytes(headerPrefix, nonce, ct),
    headerPrefix,
  };
}

export async function openHttpResponseBytes(
  raw: Uint8Array,
  kS2c: CryptoKey,
  expectedHeaderPrefix: Uint8Array
): Promise<{ s: number; d: unknown }> {
  if (raw.byteLength < 25 + 12 + 16) {
    throw new Error('加密响应信封长度无效');
  }
  for (let i = 0; i < 25; i++) {
    if (raw[i] !== expectedHeaderPrefix[i]) {
      throw new Error('安全告警：响应信封序号与请求不匹配');
    }
  }
  const nonce = new Uint8Array(raw.subarray(25, 37));
  const ct = new Uint8Array(raw.subarray(37));
  const aad = concatBytes(expectedHeaderPrefix, utf8('resp'));
  const plainBuf = await getSubtle().decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
    kS2c,
    ct
  );
  const parsed = JSON.parse(td.decode(plainBuf)) as { s?: number; d?: unknown };
  if (typeof parsed.s !== 'number') {
    throw new Error('响应信封载荷格式无效');
  }
  return { s: parsed.s, d: parsed.d };
}

export async function sealWsFrameBytes(
  kWsC2s: CryptoKey,
  seq: number,
  jsonText: string
): Promise<Uint8Array<ArrayBuffer>> {
  const header = concatBytes(new Uint8Array([E2E_VERSION]), u64ToBeBytes(seq));
  const nonce = getRandomBytes(12);
  const aad = concatBytes(header, utf8('ws-c2s'));
  const ct = new Uint8Array(
    await getSubtle().encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      kWsC2s,
      utf8(jsonText)
    )
  );
  return concatBytes(header, nonce, ct);
}

export async function openWsFrameBytes(
  raw: Uint8Array,
  kWsS2c: CryptoKey,
  lastMaxSeq: number
): Promise<{ text: string; seq: number }> {
  if (raw.byteLength < 9 + 12 + 16 || raw[0] !== E2E_VERSION) {
    throw new Error('实时加密帧格式无效');
  }
  const seq = bytesToU64Be(raw, 1);
  if (seq <= 0 || seq <= lastMaxSeq) {
    throw new Error('检测到乱序或重放的实时加密帧');
  }
  const header = raw.subarray(0, 9);
  const nonce = new Uint8Array(raw.subarray(9, 21));
  const ct = new Uint8Array(raw.subarray(21));
  const aad = concatBytes(header, utf8('ws-s2c'));
  const plainBuf = await getSubtle().decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
    kWsS2c,
    ct
  );
  return { text: td.decode(plainBuf), seq };
}

// ---------- IndexedDB 不可导出 CryptoKey 句柄持久化（零明文落盘） ----------

function openKeyDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === 'undefined') return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function savePskKeyToIdb(key: CryptoKey): Promise<void> {
  const db = await openKeyDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(key, IDB_KEY_ID);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

async function loadPskKeyFromIdb(): Promise<CryptoKey | null> {
  const db = await openKeyDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_KEY_ID);
      req.onsuccess = () => {
        const val = req.result;
        db.close();
        resolve(val instanceof CryptoKey ? val : null);
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      db.close();
      resolve(null);
    }
  });
}

async function clearPskKeyFromIdb(): Promise<void> {
  const db = await openKeyDb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(IDB_KEY_ID);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

// ---------- 运行时端到端加密通道管理器单例 ----------

export class E2eSessionManager {
  private mode: E2eMode = 'off';
  private enabled = false;
  private enforced = false;
  private pskKey: CryptoKey | null = null;
  private tokEncKey: CryptoKey | null = null;
  private tokNonceKey: CryptoKey | null = null;
  private channel: DerivedChannelKeys | null = null;
  private httpSeq = 0;
  private wsC2sSeq = 0;
  private wsS2cMaxSeq = 0;
  private handshakeInFlight: Promise<void> | null = null;
  private peerTokenCache = new Map<string, string>();
  private stateListeners = new Set<() => void>();

  configure(enabled: boolean, enforced: boolean, mode?: E2eMode) {
    const resolvedMode: E2eMode = mode ?? (enabled ? 'psk' : 'off');
    // 纯 HTTP 局域网无 crypto.subtle 且服务端未强制要求时，自动平滑回退，避免锁死局域网访问
    if (resolvedMode === 'auto' && !enforced && !isWebCryptoAvailable()) {
      this.mode = 'off';
      this.enabled = false;
      this.enforced = false;
      this.clearMemory();
      this.emitChange();
      return;
    }
    const modeChanged = this.mode !== resolvedMode;
    this.mode = resolvedMode;
    this.enabled = enabled && resolvedMode !== 'off';
    this.enforced = this.enabled && enforced;
    if (!this.enabled || modeChanged) {
      this.clearMemory();
    }
    this.emitChange();
  }

  getMode(): E2eMode {
    return this.mode;
  }

  isAutoMode(): boolean {
    return this.enabled && this.mode === 'auto';
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  isEnforced(): boolean {
    return this.enabled && this.enforced;
  }

  hasPskKey(): boolean {
    return this.pskKey !== null;
  }

  /** 是否具备无需用户输入即可静默建立/重建加密通道的能力 */
  canAutoHandshake(): boolean {
    if (!this.enabled) return false;
    if (this.mode === 'auto') return isWebCryptoAvailable();
    return this.pskKey !== null;
  }

  hasTokenKeys(): boolean {
    return this.tokEncKey !== null && this.tokNonceKey !== null;
  }

  isReady(): boolean {
    if (!this.enabled || this.channel === null) return false;
    if (this.mode === 'auto') return true;
    return this.tokEncKey !== null;
  }

  getKidB64(): string | null {
    return this.channel?.kidB64 ?? null;
  }

  subscribe(fn: () => void): () => void {
    this.stateListeners.add(fn);
    return () => this.stateListeners.delete(fn);
  }

  private emitChange() {
    for (const fn of this.stateListeners) {
      try {
        fn();
      } catch {
        // ignore
      }
    }
  }

  async applyTokenKeysFromApi(encB64: string, nonceB64: string): Promise<void> {
    const { tokEncKey, tokNonceKey } = await importRawTokenKeys(encB64, nonceB64);
    this.tokEncKey = tokEncKey;
    this.tokNonceKey = tokNonceKey;
    this.peerTokenCache.clear();
    this.emitChange();
  }

  async tryAutoUnlockFromIdb(): Promise<boolean> {
    if (!this.enabled) return true;
    if (this.mode === 'auto') {
      if (!isWebCryptoAvailable()) {
        return !this.enforced;
      }
      if (this.channel && Date.now() < this.channel.expiresAtMs) {
        return true;
      }
      try {
        await this.handshake();
        return true;
      } catch {
        return false;
      }
    }
    if (this.isReady()) return true;
    try {
      const savedKey = await loadPskKeyFromIdb();
      if (!savedKey) return false;
      const { tokEncKey, tokNonceKey } = await deriveTokenKeys(savedKey);
      this.pskKey = savedKey;
      this.tokEncKey = tokEncKey;
      this.tokNonceKey = tokNonceKey;
      await this.handshake();
      return true;
    } catch (err) {
      // 服务端口令变更导致 401 时自动清理失效句柄，回退到口令输入界面
      const code = (err as { code?: string } | null)?.code;
      if (code === 'E2E_AUTH_FAILED') {
        await this.clearAll(true);
      } else {
        this.clearMemory();
      }
      return false;
    }
  }

  async unlockWithPassphrase(passphrase: string, persistInIdb: boolean): Promise<void> {
    const clean = passphrase.trim();
    if (clean.length < 12) {
      throw new Error('端到端保护口令长度至少 12 位');
    }
    const pskKey = await derivePskKey(clean);
    const { tokEncKey, tokNonceKey } = await deriveTokenKeys(pskKey);
    const prevPsk = this.pskKey;
    const prevTokEnc = this.tokEncKey;
    const prevTokNonce = this.tokNonceKey;
    this.pskKey = pskKey;
    this.tokEncKey = tokEncKey;
    this.tokNonceKey = tokNonceKey;
    try {
      await this.handshake();
      if (persistInIdb) {
        await savePskKeyToIdb(pskKey);
      } else {
        await clearPskKeyFromIdb();
      }
      this.emitChange();
    } catch (err) {
      this.pskKey = prevPsk;
      this.tokEncKey = prevTokEnc;
      this.tokNonceKey = prevTokNonce;
      throw err;
    }
  }

  async handshake(): Promise<void> {
    if (this.handshakeInFlight) {
      return this.handshakeInFlight;
    }
    const run = this.doHandshake();
    this.handshakeInFlight = run;
    try {
      await run;
    } finally {
      if (this.handshakeInFlight === run) {
        this.handshakeInFlight = null;
      }
    }
  }

  private async doHandshake(): Promise<void> {
    const hsCtrl = new AbortController();
    const hsTimer = setTimeout(() => hsCtrl.abort(), 10_000);
    try {
      if (this.mode === 'auto') {
        const hello = await buildAutoHandshakeClientHello();
        const resp = await fetch('/api/e2e/handshake', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
          body: JSON.stringify(hello.reqBody),
          signal: hsCtrl.signal,
        });
        const data = (await resp.json().catch(() => ({}))) as HandshakeWireResp;
        if (!resp.ok || !data.ok) {
          const err = new Error(data.error || `安全握手失败 (${resp.status})`) as Error & {
            status?: number;
            code?: string;
          };
          err.status = resp.status;
          err.code = data.code;
          throw err;
        }
        const { channel, tokenKeys } = await finishAutoHandshakeFromServerResp(
          hello.privateKey,
          hello.cPub,
          hello.cNonce,
          data
        );
        this.channel = channel;
        if (tokenKeys) {
          this.tokEncKey = tokenKeys.tokEncKey;
          this.tokNonceKey = tokenKeys.tokNonceKey;
        }
        this.httpSeq = 0;
        this.wsC2sSeq = 0;
        this.wsS2cMaxSeq = 0;
        this.emitChange();
        return;
      }

      if (!this.pskKey) {
        throw new Error('尚未验证端到端保护口令');
      }
      const hello = await buildHandshakeClientHello(this.pskKey);
      const resp = await fetch('/api/e2e/handshake', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify(hello.reqBody),
        signal: hsCtrl.signal,
      });
      const data = (await resp.json().catch(() => ({}))) as HandshakeWireResp;
      if (!resp.ok || !data.ok) {
        const err = new Error(data.error || `安全握手失败 (${resp.status})`) as Error & {
          status?: number;
          code?: string;
        };
        err.status = resp.status;
        err.code = data.code;
        throw err;
      }
      const ch = await finishHandshakeFromServerResp(
        this.pskKey,
        hello.privateKey,
        hello.cPub,
        hello.cNonce,
        data
      );
      this.channel = ch;
      this.httpSeq = 0;
      this.wsC2sSeq = 0;
      this.wsS2cMaxSeq = 0;
      this.emitChange();
    } finally {
      clearTimeout(hsTimer);
    }
  }

  async ensureChannel(): Promise<void> {
    if (!this.enabled) return;
    if (this.channel && Date.now() < this.channel.expiresAtMs) return;
    if (this.mode !== 'auto' && !this.pskKey) {
      throw new Error('端到端安全通道已锁定，请重新输入口令');
    }
    await this.handshake();
  }

  async sealHttpRequest(
    method: string,
    path: string,
    bodyObj?: unknown
  ): Promise<{
    frame: Uint8Array<ArrayBuffer>;
    headerPrefix: Uint8Array<ArrayBuffer>;
    kS2c: CryptoKey;
    kidB64: string;
  }> {
    await this.ensureChannel();
    const ch = this.channel;
    if (!ch) {
      throw new Error('端到端安全通道未就绪');
    }
    this.httpSeq += 1;
    const seq = this.httpSeq;
    const { frame, headerPrefix } = await sealHttpEnvelopeBytes(
      ch.kid,
      ch.kC2s,
      seq,
      method,
      path,
      bodyObj
    );
    return { frame, headerPrefix, kS2c: ch.kS2c, kidB64: ch.kidB64 };
  }

  async openHttpResponse(
    raw: Uint8Array,
    kS2c: CryptoKey,
    expectedHeaderPrefix: Uint8Array
  ): Promise<{ s: number; d: unknown }> {
    return openHttpResponseBytes(raw, kS2c, expectedHeaderPrefix);
  }

  /**
   * 为单条 WebSocket 连接派生独立的密钥与序号会话，防止 HTTP 通道 TTL 续期或 440 重握手覆盖正在活跃的 WS 连接状态
   */
  createWsCryptoSession(): WsCryptoSession | null {
    const ch = this.channel;
    if (!ch) return null;
    return new WsCryptoSession(ch.kWsC2s, ch.kWsS2c);
  }

  resetWsCounters() {
    this.wsC2sSeq = 0;
    this.wsS2cMaxSeq = 0;
  }

  async encryptWsFrame(jsonText: string): Promise<Uint8Array<ArrayBuffer>> {
    const ch = this.channel;
    if (!ch) throw new Error('端到端实时通道未就绪');
    this.wsC2sSeq += 1;
    return sealWsFrameBytes(ch.kWsC2s, this.wsC2sSeq, jsonText);
  }

  async decryptWsFrame(raw: Uint8Array): Promise<string> {
    const ch = this.channel;
    if (!ch) throw new Error('端到端实时通道未就绪');
    const { text, seq } = await openWsFrameBytes(raw, ch.kWsS2c, this.wsS2cMaxSeq);
    this.wsS2cMaxSeq = seq;
    return text;
  }

  getPeerTokenSync(peerId: string): string | null {
    if (!this.enabled) return peerId;
    const trimmed = peerId.trim();
    if (!trimmed || trimmed.startsWith(PEER_TOKEN_PREFIX)) return trimmed;
    return this.peerTokenCache.get(trimmed) ?? null;
  }

  async sealPeerToken(peerId: string): Promise<string> {
    if (!this.enabled) return peerId;
    const trimmed = peerId.trim();
    if (!trimmed || trimmed.startsWith(PEER_TOKEN_PREFIX)) return trimmed;
    const cached = this.peerTokenCache.get(trimmed);
    if (cached) return cached;
    if (!this.tokEncKey || !this.tokNonceKey) {
      return '';
    }
    const tok = await sealPeerIdWithKeys(trimmed, this.tokEncKey, this.tokNonceKey);
    if (this.peerTokenCache.size > 4000) {
      const oldest = this.peerTokenCache.keys().next().value;
      if (oldest) this.peerTokenCache.delete(oldest);
    }
    this.peerTokenCache.set(trimmed, tok);
    return tok;
  }

  clearMemory() {
    this.pskKey = null;
    this.tokEncKey = null;
    this.tokNonceKey = null;
    this.channel = null;
    this.httpSeq = 0;
    this.wsC2sSeq = 0;
    this.wsS2cMaxSeq = 0;
    this.peerTokenCache.clear();
    this.emitChange();
  }

  async clearAll(wipeIdb: boolean): Promise<void> {
    this.clearMemory();
    if (wipeIdb) {
      await clearPskKeyFromIdb();
    }
  }
}

/**
 * 单条 WebSocket 连接专属加密会话：独立维护密钥与收发序号，不受 HTTP 通道续期/重握手影响
 */
export class WsCryptoSession {
  private c2sSeq = 0;
  private s2cMaxSeq = 0;
  constructor(
    private readonly kWsC2s: CryptoKey,
    private readonly kWsS2c: CryptoKey
  ) {}

  async encryptFrame(jsonText: string): Promise<Uint8Array<ArrayBuffer>> {
    this.c2sSeq += 1;
    return sealWsFrameBytes(this.kWsC2s, this.c2sSeq, jsonText);
  }

  async decryptFrame(raw: Uint8Array): Promise<string> {
    const { text, seq } = await openWsFrameBytes(raw, this.kWsS2c, this.s2cMaxSeq);
    this.s2cMaxSeq = seq;
    return text;
  }
}

export const e2e = new E2eSessionManager();
