//! Chime 服务端应用层端到端加密参考实现（纯密码学验证样本）
//!
//! 本模块使用 Rust `ring 0.17` 实现与前端 `security-samples/src/e2eCrypto.ts`
//! 逐字节对齐的端到端加密原语，用于独立核验以下安全属性：
//! - PBKDF2-HMAC-SHA256（210,000 次迭代）口令派生与确定性会话短令牌；
//! - PSK 模式双向 HMAC 认证的临时 ECDH-P256 握手（防中间人篡改公钥 + 前向保密）；
//! - Auto 模式零口令临时 ECDH-P256 握手与受保护的令牌派生包（`tok_box`）；
//! - HTTP 加密二进制信封（AAD 绑定版本、通道 ID、请求序号与方向）及 64 位滑动防重放窗口；
//! - WebSocket 双向加密二进制帧与严格单调递增序号防重放。

use std::fmt;
use std::num::NonZeroU32;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;

pub const E2E_VERSION: u8 = 1;
pub const E2E_PBKDF2_ITERS: u32 = 210_000;
pub const E2E_PBKDF2_SALT: &[u8] = b"chime-e2e-v1-pbkdf2-salt";
pub const E2E_AUTO_HKDF_SALT: &[u8] = b"chime-e2e-auto-v1-hkdf-salt";
pub const PEER_TOKEN_PREFIX: &str = "t1.";
pub const PEER_TOKEN_AAD: &[u8] = b"chime-peer-v1";
pub const TOK_BOX_AAD_PREFIX: &[u8] = b"chime-tok-box-v1|";
pub const HANDSHAKE_CLOCK_SKEW_SECS: i64 = 180;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    BadFormat(&'static str),
    ClockSkew,
    AuthFailed,
    Replay,
    DecryptFailed,
    Internal,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadFormat(msg) => write!(f, "格式无效: {msg}"),
            Self::ClockSkew => write!(f, "握手时间戳超出允许偏移窗口"),
            Self::AuthFailed => write!(f, "握手签章校验失败"),
            Self::Replay => write!(f, "检测到重复或乱序重放包"),
            Self::DecryptFailed => write!(f, "AEAD 解密或完整度校验失败"),
            Self::Internal => write!(f, "密码学内部错误"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeRequest {
    pub v: u8,
    pub c_pub: String,
    pub c_nonce: String,
    pub ts: i64,
    #[serde(default)]
    pub c_mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeResponse {
    pub ok: bool,
    pub v: u8,
    pub mode: String,
    pub kid: String,
    pub s_pub: String,
    pub s_nonce: String,
    pub s_mac: String,
    pub ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tok_box: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TokenKeys {
    pub enc_key: [u8; 32],
    pub nonce_key: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ChannelKeys {
    pub kid: [u8; 16],
    pub k_c2s: [u8; 32],
    pub k_s2c: [u8; 32],
    pub k_ws_c2s: [u8; 32],
    pub k_ws_s2c: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InnerHttpRequest {
    pub m: String,
    pub p: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InnerHttpResponse {
    pub s: u16,
    pub d: Value,
}

#[derive(Debug, Clone)]
pub struct OpenedHttpEnvelope {
    pub kid: [u8; 16],
    pub seq: u64,
    pub header_prefix: [u8; 25],
    pub request: InnerHttpRequest,
}

#[derive(Serialize, Deserialize)]
struct TokBoxPayload {
    e: String,
    n: String,
}

/// 64 位滑动防重放窗口：允许并发 HTTP 请求小幅乱序，同时严格拦截重复序号与过旧包。
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    max_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// 只读预检：在执行 AEAD 解密前快速拦截明显重放包，且不提前修改窗口状态。
    pub fn can_accept(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if self.max_seq == 0 || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    /// 校验并将已通过 AEAD 验证的序号写入滑动窗口。
    pub fn check_and_mark(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if self.max_seq == 0 {
            self.max_seq = seq;
            self.bitmap = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_seq = seq;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 64 {
            return false;
        }
        let bit = 1u64 << diff;
        if (self.bitmap & bit) != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}

fn hmac_sha256(key_bytes: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn derive_channel_subkeys(master: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let k_c2s = hmac_sha256(master, &[b"c2s-http-v1"]);
    let k_s2c = hmac_sha256(master, &[b"s2c-http-v1"]);
    let k_ws_c2s = hmac_sha256(master, &[b"c2s-ws-v1"]);
    let k_ws_s2c = hmac_sha256(master, &[b"s2c-ws-v1"]);
    (k_c2s, k_s2c, k_ws_c2s, k_ws_s2c)
}

fn aead_seal(key_bytes: &[u8; 32], nonce_bytes: [u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| CryptoError::Internal)?);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| CryptoError::Internal)?;
    Ok(in_out)
}

fn aead_open(key_bytes: &[u8; 32], nonce_bytes: [u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| CryptoError::Internal)?);
    let mut buf = ciphertext.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| CryptoError::DecryptFailed)?;
    let len = plain.len();
    buf.truncate(len);
    Ok(buf)
}

fn decode_fixed<const N: usize>(b64: &str, label: &'static str) -> Result<[u8; N], CryptoError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|_| CryptoError::BadFormat(label))?;
    if bytes.len() != N {
        return Err(CryptoError::BadFormat(label));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// 从预共享口令通过 PBKDF2-HMAC-SHA256（210,000 次迭代）派生 32 字节 PSK 密钥。
pub fn derive_psk_key(passphrase: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(E2E_PBKDF2_ITERS).expect("non-zero iterations"),
        E2E_PBKDF2_SALT,
        passphrase.as_bytes(),
        &mut out,
    );
    out
}

/// 从 PSK 派生确定性会话短令牌所需的加密密钥与 Nonce 派生密钥。
pub fn derive_token_keys(psk_key: &[u8; 32]) -> TokenKeys {
    TokenKeys {
        enc_key: hmac_sha256(psk_key, &[b"chime-e2e-v1-peer-tok-key"]),
        nonce_key: hmac_sha256(psk_key, &[b"chime-e2e-v1-peer-tok-nonce"]),
    }
}

/// 生成确定性 URL 安全会话短令牌（`t1.<base64url>`），同一输入保持稳定以保留浏览器缓存。
pub fn seal_peer_token(peer_id: &str, keys: &TokenKeys) -> Result<String, CryptoError> {
    let trimmed = peer_id.trim();
    if trimmed.is_empty() || trimmed.starts_with(PEER_TOKEN_PREFIX) {
        return Ok(trimmed.to_string());
    }
    let mac = hmac_sha256(&keys.nonce_key, &[trimmed.as_bytes()]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&mac[..12]);
    let ct = aead_seal(&keys.enc_key, nonce, PEER_TOKEN_AAD, trimmed.as_bytes())?;
    let mut combined = Vec::with_capacity(12 + ct.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ct);
    Ok(format!("{PEER_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(combined)))
}

/// 解封确定性 URL 安全会话短令牌。
pub fn open_peer_token(token: &str, keys: &TokenKeys) -> Result<String, CryptoError> {
    let raw_b64 = token
        .trim()
        .strip_prefix(PEER_TOKEN_PREFIX)
        .ok_or(CryptoError::BadFormat("peer_token_prefix"))?;
    let raw = URL_SAFE_NO_PAD
        .decode(raw_b64)
        .map_err(|_| CryptoError::BadFormat("peer_token_base64"))?;
    if raw.len() < 12 + 16 + 1 {
        return Err(CryptoError::BadFormat("peer_token_len"));
    }
    let nonce: [u8; 12] = raw[..12].try_into().map_err(|_| CryptoError::Internal)?;
    let plain = aead_open(&keys.enc_key, nonce, PEER_TOKEN_AAD, &raw[12..])?;
    String::from_utf8(plain).map_err(|_| CryptoError::BadFormat("peer_token_utf8"))
}

/// 密封 Auto 模式下发的 `tok_box`（AES-256-GCM，AAD 绑定 `chime-tok-box-v1| || kid`）。
pub fn seal_tok_box(k_s2c: &[u8; 32], kid: &[u8; 16], token_keys: &TokenKeys) -> Result<String, CryptoError> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce).map_err(|_| CryptoError::Internal)?;

    let payload = TokBoxPayload {
        e: URL_SAFE_NO_PAD.encode(token_keys.enc_key),
        n: URL_SAFE_NO_PAD.encode(token_keys.nonce_key),
    };
    let json = serde_json::to_vec(&payload).map_err(|_| CryptoError::Internal)?;
    let mut aad = Vec::with_capacity(TOK_BOX_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(TOK_BOX_AAD_PREFIX);
    aad.extend_from_slice(kid);

    let ct = aead_seal(k_s2c, nonce, &aad, &json)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

/// 解封 Auto 模式 `tok_box`。
pub fn open_tok_box(tok_box_b64: &str, k_s2c: &[u8; 32], kid: &[u8; 16]) -> Result<TokenKeys, CryptoError> {
    let raw = URL_SAFE_NO_PAD
        .decode(tok_box_b64.trim())
        .map_err(|_| CryptoError::BadFormat("tok_box_base64"))?;
    if raw.len() < 12 + 16 + 2 {
        return Err(CryptoError::BadFormat("tok_box_len"));
    }
    let nonce: [u8; 12] = raw[..12].try_into().map_err(|_| CryptoError::Internal)?;
    let mut aad = Vec::with_capacity(TOK_BOX_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(TOK_BOX_AAD_PREFIX);
    aad.extend_from_slice(kid);

    let plain = aead_open(k_s2c, nonce, &aad, &raw[12..])?;
    let payload: TokBoxPayload =
        serde_json::from_slice(&plain).map_err(|_| CryptoError::BadFormat("tok_box_json"))?;
    Ok(TokenKeys {
        enc_key: decode_fixed::<32>(&payload.e, "tok_enc_key")?,
        nonce_key: decode_fixed::<32>(&payload.n, "tok_nonce_key")?,
    })
}

/// 服务端响应 PSK 模式双向认证 ECDH-P256 握手。
pub fn server_accept_psk_handshake(
    psk_key: &[u8; 32],
    req: &HandshakeRequest,
    now_unix_secs: i64,
    ttl_secs: u64,
) -> Result<(HandshakeResponse, ChannelKeys), CryptoError> {
    if req.v != E2E_VERSION {
        return Err(CryptoError::BadFormat("version"));
    }
    if (now_unix_secs - req.ts).abs() > HANDSHAKE_CLOCK_SKEW_SECS {
        return Err(CryptoError::ClockSkew);
    }

    let c_pub = decode_fixed::<65>(&req.c_pub, "c_pub")?;
    if c_pub[0] != 0x04 {
        return Err(CryptoError::BadFormat("c_pub_uncompressed"));
    }
    let c_nonce = decode_fixed::<16>(&req.c_nonce, "c_nonce")?;
    let c_mac = decode_fixed::<32>(&req.c_mac, "c_mac")?;

    let expected_c_mac = hmac_sha256(
        psk_key,
        &[b"chime-hs-c2s-v1|", &c_pub, &c_nonce, &req.ts.to_be_bytes()],
    );
    if expected_c_mac.ct_eq(&c_mac).unwrap_u8() != 1 {
        return Err(CryptoError::AuthFailed);
    }

    let rng = SystemRandom::new();
    let s_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| CryptoError::Internal)?;
    let s_pub_obj = s_priv.compute_public_key().map_err(|_| CryptoError::Internal)?;
    let s_pub = s_pub_obj.as_ref();
    if s_pub.len() != 65 {
        return Err(CryptoError::Internal);
    }

    let mut s_nonce = [0u8; 16];
    let mut kid = [0u8; 16];
    rng.fill(&mut s_nonce).map_err(|_| CryptoError::Internal)?;
    rng.fill(&mut kid).map_err(|_| CryptoError::Internal)?;

    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &c_pub);
    let master = agreement::agree_ephemeral(s_priv, &peer_pub, |shared| {
        hmac_sha256(
            psk_key,
            &[b"chime-e2e-master-v1|", shared, &c_nonce, &s_nonce, &kid],
        )
    })
    .map_err(|_| CryptoError::BadFormat("ecdh_agree"))?;

    let (k_c2s, k_s2c, k_ws_c2s, k_ws_s2c) = derive_channel_subkeys(&master);
    let s_mac = hmac_sha256(
        psk_key,
        &[b"chime-hs-s2c-v1|", &kid, &c_pub, s_pub, &c_nonce, &s_nonce],
    );

    let resp = HandshakeResponse {
        ok: true,
        v: E2E_VERSION,
        mode: "psk".to_string(),
        kid: URL_SAFE_NO_PAD.encode(kid),
        s_pub: URL_SAFE_NO_PAD.encode(s_pub),
        s_nonce: URL_SAFE_NO_PAD.encode(s_nonce),
        s_mac: URL_SAFE_NO_PAD.encode(s_mac),
        ttl_secs,
        tok_box: None,
    };
    let keys = ChannelKeys {
        kid,
        k_c2s,
        k_s2c,
        k_ws_c2s,
        k_ws_s2c,
    };
    Ok((resp, keys))
}

/// 服务端响应 Auto 模式零口令临时 ECDH-P256 握手，并可选附带加密 `tok_box`。
pub fn server_accept_auto_handshake(
    req: &HandshakeRequest,
    now_unix_secs: i64,
    ttl_secs: u64,
    token_keys: Option<&TokenKeys>,
) -> Result<(HandshakeResponse, ChannelKeys), CryptoError> {
    if req.v != E2E_VERSION {
        return Err(CryptoError::BadFormat("version"));
    }
    if (now_unix_secs - req.ts).abs() > HANDSHAKE_CLOCK_SKEW_SECS {
        return Err(CryptoError::ClockSkew);
    }

    let c_pub = decode_fixed::<65>(&req.c_pub, "c_pub")?;
    if c_pub[0] != 0x04 {
        return Err(CryptoError::BadFormat("c_pub_uncompressed"));
    }
    let c_nonce = decode_fixed::<16>(&req.c_nonce, "c_nonce")?;

    let rng = SystemRandom::new();
    let s_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| CryptoError::Internal)?;
    let s_pub_obj = s_priv.compute_public_key().map_err(|_| CryptoError::Internal)?;
    let s_pub = s_pub_obj.as_ref();
    if s_pub.len() != 65 {
        return Err(CryptoError::Internal);
    }

    let mut s_nonce = [0u8; 16];
    let mut kid = [0u8; 16];
    rng.fill(&mut s_nonce).map_err(|_| CryptoError::Internal)?;
    rng.fill(&mut kid).map_err(|_| CryptoError::Internal)?;

    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, &c_pub);
    let master = agreement::agree_ephemeral(s_priv, &peer_pub, |shared| {
        hmac_sha256(
            E2E_AUTO_HKDF_SALT,
            &[
                b"chime-e2e-auto-master-v1|",
                shared,
                &c_pub,
                s_pub,
                &c_nonce,
                &s_nonce,
                &kid,
            ],
        )
    })
    .map_err(|_| CryptoError::BadFormat("ecdh_agree"))?;

    let (k_c2s, k_s2c, k_ws_c2s, k_ws_s2c) = derive_channel_subkeys(&master);
    let s_mac = hmac_sha256(
        &master,
        &[b"chime-hs-auto-s2c-v1|", &kid, &c_pub, s_pub, &c_nonce, &s_nonce],
    );
    let tok_box = match token_keys {
        Some(tk) => Some(seal_tok_box(&k_s2c, &kid, tk)?),
        None => None,
    };

    let resp = HandshakeResponse {
        ok: true,
        v: E2E_VERSION,
        mode: "auto".to_string(),
        kid: URL_SAFE_NO_PAD.encode(kid),
        s_pub: URL_SAFE_NO_PAD.encode(s_pub),
        s_nonce: URL_SAFE_NO_PAD.encode(s_nonce),
        s_mac: URL_SAFE_NO_PAD.encode(s_mac),
        ttl_secs,
        tok_box,
    };
    let keys = ChannelKeys {
        kid,
        k_c2s,
        k_s2c,
        k_ws_c2s,
        k_ws_s2c,
    };
    Ok((resp, keys))
}

/// 封装客户端到服务端的 HTTP 二进制密文信封（`v[1] || kid[16] || seq[8] || nonce[12] || ct+tag`）。
pub fn seal_http_request(
    kid: &[u8; 16],
    k_c2s: &[u8; 32],
    seq: u64,
    req: &InnerHttpRequest,
) -> Result<(Vec<u8>, [u8; 25]), CryptoError> {
    let mut header_prefix = [0u8; 25];
    header_prefix[0] = E2E_VERSION;
    header_prefix[1..17].copy_from_slice(kid);
    header_prefix[17..25].copy_from_slice(&seq.to_be_bytes());

    let rng = SystemRandom::new();
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce).map_err(|_| CryptoError::Internal)?;

    let mut aad = Vec::with_capacity(28);
    aad.extend_from_slice(&header_prefix);
    aad.extend_from_slice(b"req");

    let pt = serde_json::to_vec(req).map_err(|_| CryptoError::Internal)?;
    let ct = aead_seal(k_c2s, nonce, &aad, &pt)?;

    let mut frame = Vec::with_capacity(25 + 12 + ct.len());
    frame.extend_from_slice(&header_prefix);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ct);
    Ok((frame, header_prefix))
}

/// 服务端解封 HTTP 请求信封并执行滑动防重放检查（解密成功后才推进窗口）。
pub fn open_http_request(
    frame: &[u8],
    channel: &ChannelKeys,
    replay: &mut ReplayWindow,
) -> Result<OpenedHttpEnvelope, CryptoError> {
    if frame.len() < 25 + 12 + 16 || frame[0] != E2E_VERSION {
        return Err(CryptoError::BadFormat("http_envelope"));
    }
    let kid: [u8; 16] = frame[1..17].try_into().map_err(|_| CryptoError::Internal)?;
    if kid.ct_eq(&channel.kid).unwrap_u8() != 1 {
        return Err(CryptoError::AuthFailed);
    }
    let seq = u64::from_be_bytes(frame[17..25].try_into().map_err(|_| CryptoError::Internal)?);
    if !replay.can_accept(seq) {
        return Err(CryptoError::Replay);
    }

    let header_prefix: [u8; 25] = frame[..25].try_into().map_err(|_| CryptoError::Internal)?;
    let nonce: [u8; 12] = frame[25..37].try_into().map_err(|_| CryptoError::Internal)?;
    let mut aad = Vec::with_capacity(28);
    aad.extend_from_slice(&header_prefix);
    aad.extend_from_slice(b"req");

    let plain = aead_open(&channel.k_c2s, nonce, &aad, &frame[37..])?;
    let request: InnerHttpRequest =
        serde_json::from_slice(&plain).map_err(|_| CryptoError::BadFormat("http_inner_json"))?;

    if !replay.check_and_mark(seq) {
        return Err(CryptoError::Replay);
    }
    Ok(OpenedHttpEnvelope {
        kid,
        seq,
        header_prefix,
        request,
    })
}

/// 服务端封装 HTTP 响应信封，AAD 严格绑定对应请求的 25 字节 `header_prefix`。
pub fn seal_http_response(
    header_prefix: &[u8; 25],
    k_s2c: &[u8; 32],
    resp: &InnerHttpResponse,
) -> Result<Vec<u8>, CryptoError> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce).map_err(|_| CryptoError::Internal)?;

    let mut aad = Vec::with_capacity(29);
    aad.extend_from_slice(header_prefix);
    aad.extend_from_slice(b"resp");

    let pt = serde_json::to_vec(resp).map_err(|_| CryptoError::Internal)?;
    let ct = aead_seal(k_s2c, nonce, &aad, &pt)?;

    let mut frame = Vec::with_capacity(25 + 12 + ct.len());
    frame.extend_from_slice(header_prefix);
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ct);
    Ok(frame)
}

/// 客户端解封 HTTP 响应信封并校验 25 字节 `header_prefix` 防响应置换。
pub fn open_http_response(
    frame: &[u8],
    k_s2c: &[u8; 32],
    expected_header_prefix: &[u8; 25],
) -> Result<InnerHttpResponse, CryptoError> {
    if frame.len() < 25 + 12 + 16 {
        return Err(CryptoError::BadFormat("http_resp_len"));
    }
    if frame[..25].ct_eq(expected_header_prefix).unwrap_u8() != 1 {
        return Err(CryptoError::AuthFailed);
    }
    let nonce: [u8; 12] = frame[25..37].try_into().map_err(|_| CryptoError::Internal)?;
    let mut aad = Vec::with_capacity(29);
    aad.extend_from_slice(expected_header_prefix);
    aad.extend_from_slice(b"resp");

    let plain = aead_open(k_s2c, nonce, &aad, &frame[37..])?;
    serde_json::from_slice(&plain).map_err(|_| CryptoError::BadFormat("http_resp_json"))
}

/// 单条 WebSocket 连接持有的双向二进制加密会话（严格单调序号防重放）。
pub struct WsCryptoSession {
    k_s2c: [u8; 32],
    k_c2s: [u8; 32],
    s2c_seq: u64,
    c2s_max_seq: u64,
    rng: SystemRandom,
}

impl WsCryptoSession {
    pub fn from_channel(channel: &ChannelKeys) -> Self {
        Self {
            k_s2c: channel.k_ws_s2c,
            k_c2s: channel.k_ws_c2s,
            s2c_seq: 0,
            c2s_max_seq: 0,
            rng: SystemRandom::new(),
        }
    }

    pub fn encrypt_s2c(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.s2c_seq = self.s2c_seq.wrapping_add(1).max(1);
        let mut header = [0u8; 9];
        header[0] = E2E_VERSION;
        header[1..9].copy_from_slice(&self.s2c_seq.to_be_bytes());

        let mut nonce = [0u8; 12];
        self.rng.fill(&mut nonce).map_err(|_| CryptoError::Internal)?;

        let mut aad = Vec::with_capacity(15);
        aad.extend_from_slice(&header);
        aad.extend_from_slice(b"ws-s2c");

        let ct = aead_seal(&self.k_s2c, nonce, &aad, plaintext)?;
        let mut out = Vec::with_capacity(9 + 12 + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt_c2s(&mut self, frame: &[u8]) -> Result<(Vec<u8>, u64), CryptoError> {
        if frame.len() < 9 + 12 + 16 || frame[0] != E2E_VERSION {
            return Err(CryptoError::BadFormat("ws_frame"));
        }
        let seq = u64::from_be_bytes(frame[1..9].try_into().map_err(|_| CryptoError::Internal)?);
        if seq == 0 || seq <= self.c2s_max_seq {
            return Err(CryptoError::Replay);
        }
        let nonce: [u8; 12] = frame[9..21].try_into().map_err(|_| CryptoError::Internal)?;
        let mut aad = Vec::with_capacity(15);
        aad.extend_from_slice(&frame[..9]);
        aad.extend_from_slice(b"ws-c2s");

        let plain = aead_open(&self.k_c2s, nonce, &aad, &frame[21..])?;
        self.c2s_max_seq = seq;
        Ok((plain, seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn client_build_psk_hello(
        psk: &[u8; 32],
        ts: i64,
    ) -> (EphemeralPrivateKey, [u8; 65], [u8; 16], HandshakeRequest) {
        let rng = SystemRandom::new();
        let c_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let c_pub_obj = c_priv.compute_public_key().unwrap();
        let mut c_pub = [0u8; 65];
        c_pub.copy_from_slice(c_pub_obj.as_ref());
        let mut c_nonce = [0u8; 16];
        rng.fill(&mut c_nonce).unwrap();
        let c_mac = hmac_sha256(
            psk,
            &[b"chime-hs-c2s-v1|", &c_pub, &c_nonce, &ts.to_be_bytes()],
        );
        let req = HandshakeRequest {
            v: E2E_VERSION,
            c_pub: URL_SAFE_NO_PAD.encode(c_pub),
            c_nonce: URL_SAFE_NO_PAD.encode(c_nonce),
            ts,
            c_mac: URL_SAFE_NO_PAD.encode(c_mac),
        };
        (c_priv, c_pub, c_nonce, req)
    }

    fn client_finish_psk_handshake(
        psk: &[u8; 32],
        c_priv: EphemeralPrivateKey,
        c_pub: &[u8; 65],
        c_nonce: &[u8; 16],
        resp: &HandshakeResponse,
    ) -> Result<ChannelKeys, CryptoError> {
        let kid = decode_fixed::<16>(&resp.kid, "kid")?;
        let s_pub = decode_fixed::<65>(&resp.s_pub, "s_pub")?;
        let s_nonce = decode_fixed::<16>(&resp.s_nonce, "s_nonce")?;
        let s_mac = decode_fixed::<32>(&resp.s_mac, "s_mac")?;

        let expected = hmac_sha256(
            psk,
            &[b"chime-hs-s2c-v1|", &kid, c_pub, &s_pub, c_nonce, &s_nonce],
        );
        if expected.ct_eq(&s_mac).unwrap_u8() != 1 {
            return Err(CryptoError::AuthFailed);
        }

        let peer = UnparsedPublicKey::new(&ECDH_P256, &s_pub);
        let master = agreement::agree_ephemeral(c_priv, &peer, |shared| {
            hmac_sha256(
                psk,
                &[b"chime-e2e-master-v1|", shared, c_nonce, &s_nonce, &kid],
            )
        })
        .map_err(|_| CryptoError::Internal)?;
        let (k_c2s, k_s2c, k_ws_c2s, k_ws_s2c) = derive_channel_subkeys(&master);
        Ok(ChannelKeys {
            kid,
            k_c2s,
            k_s2c,
            k_ws_c2s,
            k_ws_s2c,
        })
    }

    #[test]
    fn deterministic_peer_token_roundtrip_and_cross_language_vector() {
        let psk = derive_psk_key("ChimeVectorPass!2026");
        let keys = derive_token_keys(&psk);

        let tok1 = seal_peer_token("peer_alice_demo", &keys).unwrap();
        let tok2 = seal_peer_token("peer_alice_demo", &keys).unwrap();
        let tok_other = seal_peer_token("peer_bob_demo", &keys).unwrap();

        assert!(tok1.starts_with(PEER_TOKEN_PREFIX));
        // 跨语言固定黄金测试向量（与 security-samples/src/e2eCrypto.test.ts WebCrypto 断言逐字节一致）
        assert_eq!(
            tok1,
            "t1.F8llTS4HT7GpLrOPtsyQYT_aZLhV2G1hDoSFjf9y8irC3jYWBN5RGiwgIA"
        );
        assert_eq!(tok1, tok2);
        assert_ne!(tok1, tok_other);
        assert!(!tok1.contains("alice"));
        // 幂等性：已封签令牌不会二次加密
        assert_eq!(seal_peer_token(&tok1, &keys).unwrap(), tok1);
        assert_eq!(open_peer_token(&tok1, &keys).unwrap(), "peer_alice_demo");
        // 篡改密文必须被 AEAD 拦截
        let mut tampered = tok1.clone();
        tampered.push('A');
        assert!(open_peer_token(&tampered, &keys).is_err());
    }

    #[test]
    fn psk_handshake_blocks_mitm_and_clock_skew() {
        let psk = derive_psk_key("MyUltraStrongE2EPass!2026");
        let now = 1_735_689_600;

        // 1. 超过时钟偏移窗口应被拒绝
        let (_, _, _, old_req) = client_build_psk_hello(&psk, now - 600);
        assert_eq!(
            server_accept_psk_handshake(&psk, &old_req, now, 3600).unwrap_err(),
            CryptoError::ClockSkew
        );

        // 2. 篡改客户端 c_mac 应被拒绝
        let (_, _, _, mut bad_req) = client_build_psk_hello(&psk, now);
        bad_req.c_mac = URL_SAFE_NO_PAD.encode([0xAAu8; 32]);
        assert_eq!(
            server_accept_psk_handshake(&psk, &bad_req, now, 3600).unwrap_err(),
            CryptoError::AuthFailed
        );

        // 3. 正常握手 -> 双端派生出完全一致的 4 组子密钥
        let (c_priv, c_pub, c_nonce, req) = client_build_psk_hello(&psk, now);
        let (resp, srv_keys) = server_accept_psk_handshake(&psk, &req, now, 3600).unwrap();

        // 4. 模拟中间节点篡改服务端公钥 s_pub -> 必须被 s_mac 验签拦截
        let mut mitm_resp = resp.clone();
        let mut bad_pub = decode_fixed::<65>(&resp.s_pub, "s_pub").unwrap();
        bad_pub[12] ^= 0xff;
        mitm_resp.s_pub = URL_SAFE_NO_PAD.encode(bad_pub);
        let rng = SystemRandom::new();
        let dummy_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        assert_eq!(
            client_finish_psk_handshake(&psk, dummy_priv, &c_pub, &c_nonce, &mitm_resp).unwrap_err(),
            CryptoError::AuthFailed
        );

        let cli_keys = client_finish_psk_handshake(&psk, c_priv, &c_pub, &c_nonce, &resp).unwrap();
        assert_eq!(cli_keys.k_c2s, srv_keys.k_c2s);
        assert_eq!(cli_keys.k_s2c, srv_keys.k_s2c);
        assert_eq!(cli_keys.k_ws_c2s, srv_keys.k_ws_c2s);
        assert_eq!(cli_keys.k_ws_s2c, srv_keys.k_ws_s2c);
    }

    #[test]
    fn auto_ecdh_handshake_and_tok_box_roundtrip() {
        let rng = SystemRandom::new();
        let c_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let c_pub_obj = c_priv.compute_public_key().unwrap();
        let mut c_pub = [0u8; 65];
        c_pub.copy_from_slice(c_pub_obj.as_ref());
        let mut c_nonce = [0u8; 16];
        rng.fill(&mut c_nonce).unwrap();

        let now = 1_735_689_600;
        let req = HandshakeRequest {
            v: E2E_VERSION,
            c_pub: URL_SAFE_NO_PAD.encode(c_pub),
            c_nonce: URL_SAFE_NO_PAD.encode(c_nonce),
            ts: now,
            c_mac: String::new(),
        };
        let tk = TokenKeys {
            enc_key: [0x63u8; 32],
            nonce_key: [0x74u8; 32],
        };

        let (resp, srv_keys) = server_accept_auto_handshake(&req, now, 3600, Some(&tk)).unwrap();
        assert_eq!(resp.mode, "auto");
        let tok_box = resp.tok_box.as_deref().expect("tok_box present");

        // 客户端侧独立派生 master 并校验 s_mac 与 tok_box
        let kid = decode_fixed::<16>(&resp.kid, "kid").unwrap();
        let s_pub = decode_fixed::<65>(&resp.s_pub, "s_pub").unwrap();
        let s_nonce = decode_fixed::<16>(&resp.s_nonce, "s_nonce").unwrap();
        let s_mac = decode_fixed::<32>(&resp.s_mac, "s_mac").unwrap();

        let peer = UnparsedPublicKey::new(&ECDH_P256, &s_pub);
        let master = agreement::agree_ephemeral(c_priv, &peer, |shared| {
            hmac_sha256(
                E2E_AUTO_HKDF_SALT,
                &[
                    b"chime-e2e-auto-master-v1|",
                    shared,
                    &c_pub,
                    &s_pub,
                    &c_nonce,
                    &s_nonce,
                    &kid,
                ],
            )
        })
        .unwrap();
        let expected_mac = hmac_sha256(
            &master,
            &[b"chime-hs-auto-s2c-v1|", &kid, &c_pub, &s_pub, &c_nonce, &s_nonce],
        );
        assert_eq!(expected_mac, s_mac);

        let (_, cli_k_s2c, _, _) = derive_channel_subkeys(&master);
        assert_eq!(cli_k_s2c, srv_keys.k_s2c);
        let opened_tk = open_tok_box(tok_box, &cli_k_s2c, &kid).unwrap();
        assert_eq!(opened_tk.enc_key, tk.enc_key);
        assert_eq!(opened_tk.nonce_key, tk.nonce_key);
    }

    #[test]
    fn http_envelope_aad_binding_and_replay_window() {
        let channel = ChannelKeys {
            kid: [0x33u8; 16],
            k_c2s: [0x11u8; 32],
            k_s2c: [0x22u8; 32],
            k_ws_c2s: [0x44u8; 32],
            k_ws_s2c: [0x55u8; 32],
        };
        let mut replay = ReplayWindow::new();

        let inner_req = InnerHttpRequest {
            m: "POST".to_string(),
            p: "/api/send".to_string(),
            b: Some(json!({ "chat": "peer_demo_01", "text": "hello" })),
        };
        let (req_frame, prefix) = seal_http_request(&channel.kid, &channel.k_c2s, 1, &inner_req).unwrap();

        // 首次解封应成功
        let opened = open_http_request(&req_frame, &channel, &mut replay).unwrap();
        assert_eq!(opened.seq, 1);
        assert_eq!(opened.request, inner_req);

        // 重放同一请求包必须被拦截
        assert_eq!(
            open_http_request(&req_frame, &channel, &mut replay).unwrap_err(),
            CryptoError::Replay
        );

        // 响应信封往返 + 序号置换拦截
        let inner_resp = InnerHttpResponse {
            s: 200,
            d: json!({ "ok": true }),
        };
        let resp_frame = seal_http_response(&opened.header_prefix, &channel.k_s2c, &inner_resp).unwrap();
        assert_eq!(
            open_http_response(&resp_frame, &channel.k_s2c, &prefix).unwrap(),
            inner_resp
        );

        let mut wrong_prefix = prefix;
        wrong_prefix[24] ^= 0x01;
        assert_eq!(
            open_http_response(&resp_frame, &channel.k_s2c, &wrong_prefix).unwrap_err(),
            CryptoError::AuthFailed
        );

        // 滑动窗口允许 64 槽内乱序并拒绝滞后 >= 64 的旧包
        let mut win = ReplayWindow::new();
        assert!(!win.check_and_mark(0));
        assert!(win.check_and_mark(10));
        assert!(win.check_and_mark(8));
        assert!(!win.check_and_mark(8));
        assert!(win.check_and_mark(100));
        assert!(!win.check_and_mark(36));
        assert!(win.check_and_mark(37));
    }

    #[test]
    fn ws_binary_frames_and_monotonic_anti_replay() {
        let channel = ChannelKeys {
            kid: [0x10u8; 16],
            k_c2s: [0x11u8; 32],
            k_s2c: [0x22u8; 32],
            k_ws_c2s: [0x44u8; 32],
            k_ws_s2c: [0x55u8; 32],
        };
        let mut srv_ws = WsCryptoSession::from_channel(&channel);

        // 模拟客户端构造两条单调递增的 C2S 加密帧
        let build_c2s = |seq: u64, msg: &str| {
            let mut hdr = [0u8; 9];
            hdr[0] = E2E_VERSION;
            hdr[1..9].copy_from_slice(&seq.to_be_bytes());
            let nonce = [0x77u8; 12];
            let mut aad = Vec::with_capacity(15);
            aad.extend_from_slice(&hdr);
            aad.extend_from_slice(b"ws-c2s");
            let ct = aead_seal(&channel.k_ws_c2s, nonce, &aad, msg.as_bytes()).unwrap();
            let mut out = Vec::with_capacity(9 + 12 + ct.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            out
        };

        let f1 = build_c2s(1, r#"{"type":"ping"}"#);
        let (p1, s1) = srv_ws.decrypt_c2s(&f1).unwrap();
        assert_eq!(s1, 1);
        assert_eq!(p1, br#"{"type":"ping"}"#);

        // 重放 seq=1 必须拒绝
        assert_eq!(srv_ws.decrypt_c2s(&f1).unwrap_err(), CryptoError::Replay);

        // S2C 加密帧可被客户端使用 k_ws_s2c 正确解开
        let s2c = srv_ws.encrypt_s2c(br#"{"event":"pong"}"#).unwrap();
        let nonce: [u8; 12] = s2c[9..21].try_into().unwrap();
        let mut aad = Vec::with_capacity(15);
        aad.extend_from_slice(&s2c[..9]);
        aad.extend_from_slice(b"ws-s2c");
        let plain = aead_open(&channel.k_ws_s2c, nonce, &aad, &s2c[21..]).unwrap();
        assert_eq!(plain, br#"{"event":"pong"}"#);
    }
}
