import { describe, expect, it } from 'vitest';
import {
  E2E_AUTO_HKDF_SALT,
  E2E_VERSION,
  buildAutoHandshakeClientHello,
  buildHandshakeClientHello,
  concatBytes,
  derivePskKey,
  deriveTokenKeys,
  finishAutoHandshakeFromServerResp,
  finishHandshakeFromServerResp,
  fromBase64Url,
  openHttpResponseBytes,
  openWsFrameBytes,
  sealHttpEnvelopeBytes,
  sealWsFrameBytes,
  sealPeerIdWithKeys,
  toBase64Url,
  utf8,
} from './e2eCrypto';

/** 用纯 WebCrypto 模拟 Rust 服务端握手与加解密，完整测试双端协议兼容性与抗 MITM/抗重放能力 */
async function simulateServerHandshake(
  pskKey: CryptoKey,
  req: { v: number; c_pub: string; c_nonce: string; ts: number; c_mac: string }
) {
  const subtle = globalThis.crypto.subtle;
  const cPub = fromBase64Url(req.c_pub);
  const cNonce = fromBase64Url(req.c_nonce);
  const sKp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const sPub = new Uint8Array(await subtle.exportKey('raw', sKp.publicKey));
  const sNonce = new Uint8Array(16).fill(0x22);
  const kid = new Uint8Array(16).fill(0x33);

  const peerC = await subtle.importKey('raw', cPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerC }, sKp.privateKey, 256));
  const masterRaw = new Uint8Array(
    await subtle.sign('HMAC', pskKey, concatBytes(utf8('chime-e2e-master-v1|'), shared, cNonce, sNonce, kid))
  );
  const masterKey = await subtle.importKey('raw', masterRaw, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const kC2s = await subtle.importKey('raw', await subtle.sign('HMAC', masterKey, utf8('c2s-http-v1')), { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const kS2c = await subtle.importKey('raw', await subtle.sign('HMAC', masterKey, utf8('s2c-http-v1')), { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const kWsC2s = await subtle.importKey('raw', await subtle.sign('HMAC', masterKey, utf8('c2s-ws-v1')), { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const kWsS2c = await subtle.importKey('raw', await subtle.sign('HMAC', masterKey, utf8('s2c-ws-v1')), { name: 'AES-GCM', length: 256 }, false, ['encrypt']);

  const sMac = new Uint8Array(
    await subtle.sign('HMAC', pskKey, concatBytes(utf8('chime-hs-s2c-v1|'), kid, cPub, sPub, cNonce, sNonce))
  );

  return {
    resp: {
      ok: true,
      v: E2E_VERSION,
      kid: toBase64Url(kid),
      s_pub: toBase64Url(sPub),
      s_nonce: toBase64Url(sNonce),
      s_mac: toBase64Url(sMac),
      ttl_secs: 3600,
    },
    keys: { kC2s, kS2c, kWsC2s, kWsS2c },
  };
}

describe('e2eCrypto (Chime E2E v1 WebCrypto)', () => {
  it('derives non-extractable PSK and deterministic peer tokens', async () => {
    const psk = await derivePskKey('ChimeVectorPass!2026');
    expect(psk.extractable).toBe(false);

    const { tokEncKey, tokNonceKey } = await deriveTokenKeys(psk);
    const tok1 = await sealPeerIdWithKeys('peer_alice_demo', tokEncKey, tokNonceKey);
    const tok2 = await sealPeerIdWithKeys('peer_alice_demo', tokEncKey, tokNonceKey);
    const tokOther = await sealPeerIdWithKeys('peer_bob_demo', tokEncKey, tokNonceKey);

    expect(tok1.startsWith('t1.')).toBe(true);
    // 跨语言固定黄金测试向量（与 security-samples/rust/src/lib.rs 的 Rust ring 0.17 断言逐字节一致）
    expect(tok1).toBe('t1.F8llTS4HT7GpLrOPtsyQYT_aZLhV2G1hDoSFjf9y8irC3jYWBN5RGiwgIA');
    expect(tok1).toBe(tok2);
    expect(tok1).not.toBe(tokOther);
    expect(tok1).not.toContain('alice');
    // 已有前缀的令牌保持幂等，避免双重加密
    expect(await sealPeerIdWithKeys(tok1, tokEncKey, tokNonceKey)).toBe(tok1);
  });

  it('completes authenticated ECDH handshake and blocks active MITM tampering', async () => {
    const psk = await derivePskKey('MyUltraStrongE2EPass!2026');
    const hello = await buildHandshakeClientHello(psk, 1735689600);
    const { resp, keys: srvKeys } = await simulateServerHandshake(psk, hello.reqBody);

    // 模拟 Cloudflare 主动篡改服务端公钥 s_pub -> 必须被 s_mac 拦截
    const tamperedPub = fromBase64Url(resp.s_pub);
    tamperedPub[12] ^= 0xff;
    await expect(
      finishHandshakeFromServerResp(psk, hello.privateKey, hello.cPub, hello.cNonce, {
        ...resp,
        s_pub: toBase64Url(tamperedPub),
      })
    ).rejects.toThrow(/签章校验失败/);

    // 正常握手应成功并派生与服务端完全一致的 4 组会话密钥
    const cli = await finishHandshakeFromServerResp(
      psk,
      hello.privateKey,
      hello.cPub,
      hello.cNonce,
      resp
    );

    // 验证 HTTP 密文信封往返 + 防响应置换 AAD 绑定
    const { frame, headerPrefix } = await sealHttpEnvelopeBytes(
      cli.kid,
      cli.kC2s,
      1,
      'POST',
      '/api/send',
      { chat: 'peer_demo_01', text: '绝密消息' }
    );
    const reqPlain = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: frame.subarray(25, 37),
        additionalData: concatBytes(headerPrefix, utf8('req')),
        tagLength: 128,
      },
      srvKeys.kC2s,
      frame.subarray(37)
    );
    expect(JSON.parse(new TextDecoder().decode(reqPlain))).toEqual({
      m: 'POST',
      p: '/api/send',
      b: { chat: 'peer_demo_01', text: '绝密消息' },
    });

    // 服务端加密响应，客户端验证解封
    const rNonce = new Uint8Array(12).fill(0x55);
    const rCt = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: rNonce,
          additionalData: concatBytes(headerPrefix, utf8('resp')),
          tagLength: 128,
        },
        srvKeys.kS2c,
        utf8(JSON.stringify({ s: 200, d: { ok: true, verified: true } }))
      )
    );
    const sealedResp = concatBytes(headerPrefix, rNonce, rCt);
    const openedResp = await openHttpResponseBytes(sealedResp, cli.kS2c, headerPrefix);
    expect(openedResp).toEqual({ s: 200, d: { ok: true, verified: true } });

    // 替换 headerPrefix 的 seq -> 必须被拦截
    const badPrefix = new Uint8Array(headerPrefix);
    badPrefix[24] ^= 0x01;
    await expect(openHttpResponseBytes(sealedResp, cli.kS2c, badPrefix)).rejects.toThrow();

    // 验证 WebSocket 二进制帧双向加解密 + 严格单调递增防重放
    const c2sFrame = await sealWsFrameBytes(cli.kWsC2s, 1, JSON.stringify({ type: 'ping', t: 123 }));
    const wsReqPlain = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: c2sFrame.subarray(9, 21),
        additionalData: concatBytes(c2sFrame.subarray(0, 9), utf8('ws-c2s')),
        tagLength: 128,
      },
      srvKeys.kWsC2s,
      c2sFrame.subarray(21)
    );
    expect(JSON.parse(new TextDecoder().decode(wsReqPlain))).toEqual({ type: 'ping', t: 123 });

    const s2cHeader = concatBytes(new Uint8Array([E2E_VERSION]), new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]));
    const s2cNonce = new Uint8Array(12).fill(0x77);
    const s2cCt = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: s2cNonce,
          additionalData: concatBytes(s2cHeader, utf8('ws-s2c')),
          tagLength: 128,
        },
        srvKeys.kWsS2c,
        utf8(JSON.stringify({ event: 'pong', t: 123 }))
      )
    );
    const s2cFrame = concatBytes(s2cHeader, s2cNonce, s2cCt);
    const openedWs = await openWsFrameBytes(s2cFrame, cli.kWsS2c, 0);
    expect(openedWs.seq).toBe(1);
    expect(JSON.parse(openedWs.text)).toEqual({ event: 'pong', t: 123 });

    // 重放同 seq=1 必须拒绝
    await expect(openWsFrameBytes(s2cFrame, cli.kWsS2c, 1)).rejects.toThrow(/重放/);
  });

  it('completes zero-passphrase Auto-ECDH handshake and unpacks authed tok_box', async () => {
    const subtle = globalThis.crypto.subtle;
    const hello = await buildAutoHandshakeClientHello(1735689600);
    expect(hello.reqBody.c_mac).toBe('');

    // 模拟 Rust 服务端 Auto 模式握手与 tok_box 封装
    const sKp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const sPub = new Uint8Array(await subtle.exportKey('raw', sKp.publicKey));
    const sNonce = new Uint8Array(16).fill(0x41);
    const kid = new Uint8Array(16).fill(0x52);

    const peerC = await subtle.importKey('raw', hello.cPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: peerC }, sKp.privateKey, 256));
    const saltKey = await subtle.importKey(
      'raw',
      utf8(E2E_AUTO_HKDF_SALT),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const masterRaw = new Uint8Array(
      await subtle.sign(
        'HMAC',
        saltKey,
        concatBytes(utf8('chime-e2e-auto-master-v1|'), shared, hello.cPub, sPub, hello.cNonce, sNonce, kid)
      )
    );
    const masterKey = await subtle.importKey(
      'raw',
      masterRaw,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign']
    );
    const kS2cRaw = new Uint8Array(await subtle.sign('HMAC', masterKey, utf8('s2c-http-v1')));
    const kS2cEnc = await subtle.importKey('raw', kS2cRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const sMac = new Uint8Array(
      await subtle.sign(
        'HMAC',
        masterKey,
        concatBytes(utf8('chime-hs-auto-s2c-v1|'), kid, hello.cPub, sPub, hello.cNonce, sNonce)
      )
    );

    const tokEncRaw = new Uint8Array(32).fill(0x63);
    const tokNonceRaw = new Uint8Array(32).fill(0x74);
    const tbNonce = new Uint8Array(12).fill(0x88);
    const tbCt = new Uint8Array(
      await subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: tbNonce,
          additionalData: concatBytes(utf8('chime-tok-box-v1|'), kid),
          tagLength: 128,
        },
        kS2cEnc,
        utf8(JSON.stringify({ e: toBase64Url(tokEncRaw), n: toBase64Url(tokNonceRaw) }))
      )
    );
    const resp = {
      ok: true,
      v: E2E_VERSION,
      mode: 'auto' as const,
      kid: toBase64Url(kid),
      s_pub: toBase64Url(sPub),
      s_nonce: toBase64Url(sNonce),
      s_mac: toBase64Url(sMac),
      ttl_secs: 3600,
      tok_box: toBase64Url(concatBytes(tbNonce, tbCt)),
    };

    // 篡改 s_mac 必须被拒
    const badMac = new Uint8Array(sMac);
    badMac[0] ^= 0xff;
    await expect(
      finishAutoHandshakeFromServerResp(hello.privateKey, hello.cPub, hello.cNonce, {
        ...resp,
        s_mac: toBase64Url(badMac),
      })
    ).rejects.toThrow(/校验失败/);

    // 正常自动握手应解开 tok_box 并生成确定性会话 URL 令牌
    const { channel, tokenKeys } = await finishAutoHandshakeFromServerResp(
      hello.privateKey,
      hello.cPub,
      hello.cNonce,
      resp
    );
    expect(channel.kidB64).toBe(resp.kid);
    expect(tokenKeys).toBeDefined();
    expect(tokenKeys!.tokEncKey.extractable).toBe(false);
    const tok = await sealPeerIdWithKeys('peer_sample_0001', tokenKeys!.tokEncKey, tokenKeys!.tokNonceKey);
    expect(tok.startsWith('t1.')).toBe(true);
    expect(tok).not.toContain('sample');
  });
});
