# 客户端与服务端加密安全参考样本（Security Samples）

本目录提供与 Chime 一致的核心安全模块参考源码与配套单元测试（涵盖 TypeScript 浏览器侧与 Rust 服务端侧），供技术用户直接阅读并在本地交叉验证：

1. **`src/e2eCrypto.ts` + `src/e2eCrypto.test.ts`**：客户端应用层加密引擎（WebCrypto）
   - 自动模式（`auto`）：零口令临时 ECDH-P256 协商 + HKDF 派生独立收发密钥 + AES-256-GCM 封装 HTTP 请求与 WebSocket 二进制帧；
   - 口令模式（`psk`）：PBKDF2-HMAC-SHA256（210,000 次迭代）派生不可导出 `CryptoKey`（仅存 IndexedDB 句柄，明文口令不落盘），对握手做双向 HMAC 校验，拦截中间节点篡改公钥；
   - 含跨语言固定黄金测试向量、响应序号绑定（AAD）校验与 WebSocket 严格单调序号防重放测试。
2. **`rust/`（`chime-e2e-reference`）**：服务端应用层密码学参考实现（Rust `ring 0.17`）
   - 与客户端 `e2eCrypto.ts` 逐字节对齐的 PBKDF2、临时 ECDH-P256 双向认证握手（PSK / Auto）、`tok_box` 密封解封、HTTP 信封与 WebSocket 二进制帧加解密；
   - 包含 64 位滑动防重放窗口（`ReplayWindow`）以及与 TypeScript 侧共享同一固定密文的跨语言测试向量。
3. **`src/sw.ts` + `src/sw.test.ts`**：PWA Service Worker 缓存隔离策略
   - 证明 Service Worker 仅缓存静态页面外壳、自托管字体与静态内置表情图，不缓存 `/api/*`（聊天消息、会话列表、媒体、文件下载）与 `/desk/*`；
   - 证明系统推送通知点击跳转前会经过同源校验，拒绝外部域名跳转与 `javascript:` 等异常路径。

> **说明**：为保持公开参考样本命名中性统一并可脱离主工程独立编译测试，`e2eCrypto.ts`、`rust/src/lib.rs` 与 `sw.ts` 的内部标识常量、缓存名称与静态资源路径已统一使用 `chime-*` / `peer` 命名，并内联了 `E2eMode` 类型定义；核心加密流程、防篡改/防重放校验与缓存隔离边界与实际运行环境保持一致。

## 本地运行验证

### TypeScript（需 Node.js 20+）

```bash
npm install
npm run check
npm test
```

### Rust（需 Rust 1.80+）

```bash
cd rust
cargo test
```
