# Chime 安全架构与隐私自证指南

本文档面向已部署或准备部署 Chime 的用户，完整说明系统的隔离边界、数据流向、全部外连清单以及如何在你自己的服务器上独立验证隐私安全性。

---

## 1. 核心架构与数据边界

Chime 运行在你自己的 NAS 或私有 Linux 服务器上，没有作者托管的中转服务器。运行时由 3 个职责分离的容器组成：

```text
浏览器 / iOS PWA
   │  HTTPS + 应用层 ECDH/AES-256-GCM
   ▼
你的反向代理（Nginx / Caddy / NPM / Lucky / Tunnel）
   │  Docker 内网或 127.0.0.1:6088（不监听 0.0.0.0）
   ▼
chime-gateway（常驻网关 · 非 root 1001:1001 · 只读根文件系统 · cap_drop: ALL）
   │  仅通过本机共享目录与 Unix Socket 协同（无跨容器 TCP 依赖）
   ▼
chime-runtime（精简桌面运行容器 · 非 root 1001:1001 · cap_drop: ALL）

chime-init（一次性初始化工具 · network_mode: none 无网卡离线运行 · 用完即退出）
```

### 容器权限矩阵

| 组件 | 运行用户 | 根文件系统 | Linux Capabilities | 网络边界 | 运行周期 |
| :--- | :---: | :---: | :--- | :--- | :--- |
| `chime-gateway` | `1001:1001` | 只读（`read_only: true`） | 全部移除（`cap_drop: ALL`）+ `no-new-privileges` | 不映射 `0.0.0.0`，可选接入纯离线隔离网 | 常驻 |
| `chime-runtime` | `1001:1001` | 常规容器层 | 全部移除（`cap_drop: ALL`）+ `no-new-privileges` | 常规出网，不暴露宿主机端口 | 常驻 |
| `chime-init` | 按需临时运行 | 只读（`read_only: true`） | 仅保留初始化所需最小项 | `network_mode: none`（容器内无网卡） | 仅首次登录/换号时手动跑 1–2 秒即退出 |

### 目录与卷挂载说明

- `./data/app`（宿主机 `0700`，属主 `1001:1001`）：存放登录会话状态库、加密配置、媒体分级缓存。
- `chime-uploads`（独立命名卷）：网页上传文件的临时中转区（`chime-gateway` 读写、`chime-runtime` 只读），送达确认或失败退出后立即清理。
- `./data/runtime`（宿主机 `0700`，属主 `1001:1001`）：
  - `chime-init` 以严格只读（`:ro`）挂载；
  - `chime-gateway` 因 SQLite WAL 模式的共享内存索引文件（`-shm`）在内核层面需要读写映射权限，容器挂载保留 `rw`，而网关在数据库引擎层强制以只读模式打开并禁用写操作，不向原始业务数据写入内容，上传临时文件亦完全隔离到独立的 `chime-uploads` 卷。
- `chime-ipc` 与 `x11-unix`（`tmpfs` 内存盘）：承载容器间 Unix Domain Socket，重启自动清空。

---

## 2. `chime-gateway` 全部对外连接清单

Chime 网关采用本地离线验签，内置零统计、零埋点与零远程授权心跳。除了你主动配置的功能外，不会发起任何外部网络连接。网关全部可能的外发请求仅限以下 3 类：

| 类别 | 触发条件 | 目标地址 | 能否被防火墙全封？ |
| :--- | :--- | :--- | :--- |
| **1. 消息推送（可选）** | 仅当你启用 Web Push 或配置了 Bark / Server酱³ / MeoW / PushPlus | 浏览器官方推送端点（Apple / FCM / Mozilla / WNS）或你填写的推送地址 | **可封**（封锁后仅停用离线推送，网页端实时收发不受影响） |
| **2. 头像按需回源（可选）** | 仅当本地数据中未缓存对应头像时触发 | 固定白名单内的官方头像静态域，禁用 3xx 跳转并拦截私网 IP | **可封**（封锁后仅显示本地已有头像或首字占位） |
| **3. 表情按需回源（可选）** | 仅当本地尚未缓存对应表情时触发 | 固定白名单内的官方媒体域后缀，禁用 3xx 跳转并拦截私网 IP | **可封**（封锁后仅展示本地已有图片与文字） |

> **关键事实**：因为 `chime-gateway` 与 `chime-runtime` 之间**完全通过本机目录与 Unix Socket 通信，不走 TCP/IP**，你可以直接把 `chime-gateway` 的全部公网出站封掉——**网页登录、实时收发消息、查看本地图片和文档、远程桌面扫码全部正常可用**，且 `chime-runtime` 的正常联网不受任何影响。

---

## 3. 账号、传输与浏览安全设计

- **启动配置校验**：未设置 ≥ 12 位登录密码（支持升级为 Argon2id 哈希）或长度 ≥ 32 字节的独立 `WEB_COOKIE_SECRET` 时，网关直接拒绝启动，不使用弱默认口令。
- **多因素与防爆破**：支持 TOTP 两步验证（2FA）、8 组一次性恢复码与 WebAuthn / Passkey 生物验证登录；登录与 2FA 接口同时实施 IP 维度 + 全局维度限流与防枚举提示；退出或踢出设备时在服务端立刻吊销会话并主动断开关联 WebSocket（状态码 `4001`）。
- **应用层端到端加密**：
  - 默认启用零口令自动加密（`WEB_E2E_MODE=auto`）：每次会话通过临时 ECDH-P256 协商会话参数，对 HTTP 业务载荷与 WebSocket 帧采用 AES-256-GCM 加密，并带单调递增序号防重放；HTTPS 公网域名下默认拒绝明文直调；
  - 也支持切换为预共享口令模式（`WEB_E2E_MODE=psk`），用 PBKDF2-HMAC-SHA256 派生不可导出 `CryptoKey` 对握手做双向签名认证，防止中间代理篡改公钥；
  - 客户端与服务端对等加密参考实现及跨语言测试向量见 [security-samples/src/e2eCrypto.ts](security-samples/src/e2eCrypto.ts) 与 [security-samples/rust/src/lib.rs](security-samples/rust/src/lib.rs)。
- **预览与浏览器侧隔离**：
  - 全站附带 `CSP`、`X-Content-Type-Options: nosniff`、`X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: no-referrer`；
  - 文件下载接口对 `.svg`、`.html`、`.xml` 及未知类型一律强制 `attachment` + `application/octet-stream` + `CSP: default-src 'none'; sandbox`；
  - 办公文档与压缩包解析内置流式字节上限与压缩比检查，防范压缩炸弹；
  - PWA Service Worker 仅缓存静态页面外壳与自托管字体，不缓存任何 `/api/*` 与 `/desk/*` 业务接口数据（源码与单测见 [security-samples/src/sw.ts](security-samples/src/sw.ts)）。
- **日志与推送脱敏**：服务端日志不打印聊天正文、密码、Cookie 与推送 Token；第三方推送支持开启「隐私模式」，开启后仅通知“收到新消息”，不向外部推送服务发送消息正文。

---

## 4. 如何在自己服务器上亲自验证？

建议按以下 4 步自主核验，全程只需本仓库公开脚本与 Linux 常见系统工具：

1. **核验容器权限与端口暴露**：
   ```bash
   bash tools/verify-isolation.sh
   ```
2. **核验公网安全头与跨站防护**：
   ```bash
   python3 tools/audit-web.py --public-url https://你的域名
   ```
3. **核验网页端零埋点与零外链**：
   打开浏览器开发者工具（F12）→ `Network` 面板，刷新并收发消息，确认所有请求仅发往你自己的域名，无第三方统计或外站 CDN 资源。
4. **实测锁死网关公网出站**：
   参考 [tools/README.md](tools/README.md) 使用 `docker-compose.offline-gw.yml` 或 `lockdown-egress.sh` 切断 `chime-gateway` 外网出站，再运行 `watch-egress.sh` 现场观察连接列表。

---

## 5. 漏洞反馈

如你发现与 Chime 相关的安全问题，请勿在公开 Issue 中直接贴出利用细节，请通过本仓库的 **GitHub Security Advisories（Private Vulnerability Reporting）** 提交私密报告，包含复现步骤与影响说明，我们会在确认后及时处理。
