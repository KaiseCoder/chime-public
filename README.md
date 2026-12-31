# Chime · 公开演示与安全验证中心

**Chime** 是一款面向 NAS 与私有 Linux 服务器的个人自托管消息 Web 端与实时推送网关，支持桌面浏览器、手机浏览器以及 iOS 主屏幕 PWA 使用。

本仓库面向所有使用者与关注隐私的技术用户公开，提供**在线交互演示入口、容器隔离与网络边界说明、可自行验证的安全自检与锁网脚本，以及客户端加密/缓存隔离参考样本**。

---

## 在线演示（无需安装）

直接打开浏览器体验完整界面与交互：https://chime-84d.pages.dev/

- 纯前端静态运行，不连接任何账号或后端服务；
- 会话、文件预览、主题字体切换、推送配置与回复均在当前浏览器内存中模拟，刷新页面即重置；
- 桌面端底部支持一键切换 **PC / 移动** 视角，方便提前体验不同屏幕布局。

---

## 核心特性概览

- **完全自托管，无中转服务器**：运行容器、消息数据与认证状态全部留在你自己的 NAS 或私有 Linux 服务器上，不经过第三方中转站。
- **轻量省资源、弱网秒开**：Rust 网关常驻内存约 20–35 MiB，前端首屏 JS + CSS 经 Brotli 预压缩约 55–60 KB，不依赖外部 CDN，自托管字体按需分片加载。
- **多层账号与传输保护**：支持 ≥ 12 位登录密码（Argon2id 存储）、TOTP 两步验证（2FA）、一次性恢复码、WebAuthn / Passkey 生物登录、IP + 全局双层限流，以及默认开启的零口令临时 ECDH-P256 + AES-256-GCM 应用层传输加密（也支持额外叠加预共享口令 PSK）。
- **容器最小权限与可验证网络边界**：网关以普通用户（`1001:1001`）、只读根文件系统、`cap_drop: ALL` 运行，默认不向公网映射宿主机端口；初始化工具 `chime-init` 配置 `network_mode: none` 离线按需执行后自动退出。
- **支持“纯离线网关”验证**：`chime-gateway` 与运行容器之间只通过本机挂载目录与 Unix Socket 协同，不依赖容器间 TCP 联网。你可以在自己的服务器上直接切断 `chime-gateway` 的公网出站（或只放行自己选用的推送服务），亲自验证没有后台上报或异常外连。
- **多端提醒与隐私模式**：内置标准 W3C Web Push（支持 iOS 16.4+ 添加到主屏幕锁屏通知与角标）及 Bark / Server酱³ / MeoW / PushPlus，可选开启隐私模式（仅提示有新消息，不向外部推送服务发送正文内容）。

---

## 本仓库包含什么？

```text
chime-public/
├── README.md                              # 项目概览与在线演示入口
├── SECURITY.md                            # 安全架构、容器权限矩阵、出站清单与隐私自证指南
├── CHANGELOG.md                           # 版本更新日志
├── THIRD_PARTY_NOTICES.md                 # 第三方开源组件与字体许可声明
├── LICENSE                                # MIT 许可（适用于本公开仓文档、脚本与样本）
├── deployer/                              # Chime 一键部署助手（Tauri 2 + Svelte 5，开源透明跨平台客户端）
├── tools/
│   ├── README.md                          # 自检与锁网工具使用说明
│   ├── verify-isolation.sh                # 一键核验容器权限、端口暴露、文件权限与离线初始化配置
│   ├── audit-web.py                       # 公网只读安全基线与首屏压缩体积自检
│   └── egress-lockdown/
│       ├── docker-compose.offline-gw.yml  # 方式 A：把网关切入 internal: true 纯离线网络的叠加配置
│       ├── lockdown-egress.sh             # 方式 B：通过 DOCKER-USER 封锁网关出站或仅放行推送白名单
│       └── watch-egress.sh                # 实时查看网关对外 TCP/UDP 连接，方便现场核验
└── security-samples/
    ├── README.md                          # 客户端与服务端加密、缓存隔离参考样本说明
    ├── package.json                       # TypeScript 独立测试工程（npm install && npm test）
    ├── src/
    │   ├── e2eCrypto.ts                   # 客户端 ECDH-P256 + AES-256-GCM / PSK 加密实现
    │   ├── e2eCrypto.test.ts              # 端到端加密、抗篡改与防重放单元测试
    │   ├── sw.ts                          # PWA Service Worker（不缓存 /api/* 与 /desk/* 私密数据）
    │   └── sw.test.ts                     # 缓存隔离边界与通知跳转防重定向单元测试
    └── rust/
        ├── Cargo.toml                     # Rust 独立测试工程（cargo test）
        └── src/lib.rs                     # 服务端对等密码学参考实现、滑动防重放窗口与跨语言测试向量
```

---

## 为什么采用“分层透明”方式发布？

对于自托管隐私工具，使用者最关心的问题是：**“数据是不是只留在我自己机器里？程序会不会偷偷往外传数据？”**

与其只做口头承诺，Chime 采用**分层透明**的方式回应信任问题：

1. **边界与客户端安全机制公开可查**：容器隔离配置、全部外发连接清单、网页端应用层加密代码与离线缓存边界均在本仓库公开，并且可以直接在浏览器开发者工具（Network 面板）中实时查看所有网页请求。
2. **服务器侧可由你亲手验证与上锁**：使用 `tools/` 下的公开脚本，你可以独立核验自己服务器上的容器运行权限、公网安全响应头，甚至直接在系统防火墙或 Docker 网络层把 `chime-gateway` 的外网出口封掉，在网络层直接确认零异常外连。
3. **服务端核心保持闭源交付**：后端核心服务、容器构建配方与自动化运维脚本不在公开仓提供，以控制滥用风险并保障长期维护与版本适配质量。

---

## 图形化一键部署助手（Windows / macOS）

不想手敲 SSH 命令或手动配置反向代理，可以直接下载本仓库开源的 **Chime Deployer**（基于 Tauri 2 + Rust + Svelte 5）：

- **直接下载安装包**：https://github.com/KaiseCoder/chime-public/releases/tag/deployer-v1.0.0
  - Windows 64 位：推荐绿色单文件 `chime-deployer.exe`（另有 `Chime.Deployer_1.0.0_x64-setup.exe` / `.msi` 安装版）；
  - macOS Apple Silicon（M1–M4）：`Chime.Deployer_1.0.0_aarch64.dmg`；
  - macOS Intel：`Chime.Deployer_1.0.0_x64.dmg`；
- **首次打开提示**：因未采购商业代码签名证书，Windows 遇拦截点「更多信息 → 仍要运行」；macOS 拖入应用程序后若提示无法验证，可在终端执行 `xattr -cr "/Applications/Chime Deployer.app"`；
- 支持远程云服务器 / NAS（SSH 自动体检架构、装 Docker、补 Swap、传包部署并自动完成扫码初始化），也支持本机 Mac（OrbStack / Docker Desktop）与 Windows 部署，以及一键无感升级与脱敏诊断；
- 所有代码完全开源，SSH 密码与网页密码仅驻留内存，不写入磁盘或外部上报。完整图文步骤与选包对照见 [deployer/README.md](deployer/README.md)。

---

## 快速自检（已部署用户）

在你的服务器上克隆本仓库后，只需几条命令即可完成全套只读核验：

```bash
# 1. 核验容器运行权限、只读根文件系统、端口暴露与本地文件权限
bash tools/verify-isolation.sh

# 2. 对你的公网 HTTPS 域名执行安全响应头、防跨站 WebSocket 与首屏体积检查
python3 tools/audit-web.py --public-url https://chat.example.com

# 3. 实时观察网关是否存在异常外连
bash tools/egress-lockdown/watch-egress.sh
```

更详细的隔离说明与防火墙锁定步骤见 [SECURITY.md](SECURITY.md) 与 [tools/README.md](tools/README.md)。

---

## 合规与使用声明

- Chime 仅面向单用户个人自托管场景（个人 NAS / 私有 Linux 服务器），不支持多租户代挂，也不应用于群发、自动化营销等违规用途。
- 本仓库与 Chime 交付镜像不包含、也不分发任何第三方闭源桌面客户端安装包；部署时由使用者自行从官方渠道获取并在本地环境使用。
- 本公开仓内的文档、脚本与 `security-samples/` 代码采用 [MIT 许可证](LICENSE)；第三方开源组件与字体许可详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
