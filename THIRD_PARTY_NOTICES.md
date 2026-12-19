# 第三方开源组件许可声明（Third-Party Notices）

本公开仓的文档、自检脚本与 `security-samples/` 样本遵循根目录 [LICENSE](LICENSE)（MIT）。Chime 交付镜像与前端静态资源包含、引用或动态链接了以下第三方开源软件与字体，在此统一列出对应的许可证、版权归属与源代码获取说明。

---

## 1. 弱 Copyleft 与特殊许可组件

### 1.1 libde265（LGPL-3.0-or-later）
- **用途**：`chime-gateway` 在 Linux 发行镜像中通过系统动态库（`libde265.so.0`，由 Debian Bookworm 官方仓库 `libde265-0` 提供）执行进程内 HEVC 静态图像帧解码。
- **许可证**：GNU Lesser General Public License v3.0 or later（LGPL-3.0-or-later）。
- **上游项目与源码**：https://github.com/strukturag/libde265 与 Debian `libde265` 源码包（可通过 `apt-get source libde265` 或 Debian Snapshot 归档获取对应发行版本的完整源码）。
- **用户替换说明**：`chime-gateway` 与 `libde265` 之间采用动态链接（`libde265.so.0`），主程序的自完整性校验仅作用于自身可执行文件，不限制替换系统或指定路径下的动态库。使用者可按 LGPL-3.0 第 4 条自由替换容器或宿主机内的兼容版本 `libde265.so.0`，并在需要时按该条款许可范围进行调试。交付镜像内完整保留 `/usr/share/doc/libde265-0/copyright` 与 `/usr/share/common-licenses/` 许可文本。

### 1.2 noVNC（`@novnc/novnc@1.7.0` · MPL-2.0）
- **用途**：前端按需加载的远程桌面浏览器客户端组件。
- **许可证**：Mozilla Public License 2.0（MPL-2.0），Copyright (C) The noVNC Authors。
- **上游项目与对应源码**：https://github.com/novnc/noVNC/tree/v1.7.0
- **说明**：直接引用未修改的官方 npm 发布包 `@novnc/novnc`（`1.7.0`），遵循 MPL-2.0 源代码与声明要求。

### 1.3 自托管开源字体（SIL Open Font License 1.1）
以下字体随前端静态包按需分片分发（不依赖外部 CDN），各字体目录内均附带完整的 `LICENSE` / `OFL.txt` 许可文本（字体本体遵循 SIL OFL 1.1，对应 npm Webfont 封装脚本遵循 MIT）：
- **Inter Variable**（`@fontsource-variable/inter@5.3.0`）：SIL OFL 1.1，https://rsms.me/inter/
- **Noto Sans SC Variable（思源黑体）**（`@fontsource-variable/noto-sans-sc@5.3.1`）：SIL OFL 1.1，https://github.com/notofonts/noto-cjk
- **LXGW WenKai Screen GB（霞鹜文楷屏幕阅读版）**（`lxgw-wenkai-screen-webfont@1.7.0`）：字体本体 SIL OFL 1.1 / Webfont 打包 MIT，https://github.com/lxgw/LxgwWenKai-Screen

---

## 2. 交付运行底座镜像（`chime-runtime-base`）系统开源组件

离线交付包中的 `chime-runtime-base` 基于 `debian:bookworm-slim` 构建，包含支持无头桌面显示与无障碍访问的 Debian 官方软件包。完整精确软件包及版本号随每次正式打包写入交付包根目录 `THIRD_PARTY_PACKAGES.txt`，镜像内 `/usr/share/doc/*/copyright` 保留各包原始版权声明。主要 Copyleft、弱 Copyleft 及特殊许可组件包括：

| 软件包 | 许可证 | 用途说明 |
| :--- | :--- | :--- |
| `x11vnc` | GPL-2.0-or-later | 按需启停的 VNC 桌面传输服务 |
| `socat` | GPL-2.0-only with OpenSSL exception | Unix Socket 与控制进程转发 |
| `dbus` / `libdbus-1-3` | AFL-2.1 OR GPL-2.0-or-later | 容器内桌面会话 D-Bus 总线 |
| `procps` | GPL-2.0-or-later / LGPL-2.1-or-later | 运行状态检查工具 |
| `at-spi2-core` / `libatspi2.0-0` / `libatk-bridge2.0-0` / `libatk1.0-0` | LGPL-2.1-or-later | Linux 无障碍辅助界面服务与库 |
| `libglib2.0-0` / `libcairo2` / `libpango-1.0-0` / `libasound2` / `libpulse0` / `libudev1` / `libcups2` | LGPL-2.1-or-later 等 | 桌面运行基础动态库 |
| `fonts-wqy-microhei` | Apache-2.0 OR GPL-3.0-or-later with Font Exception | 基础中文界面显示字体 |
| `libnss3` / `libnspr4` | MPL-2.0 | 网络安全与运行时支持库 |
| `libfreetype6` | FTL OR GPL-2.0-or-later | 字体光栅化引擎 |
| Debian Bookworm 基础镜像组件（`glibc`、`bash`、`coreutils`、`dpkg`、`tini`、`xvfb`、`jwm` 等） | LGPL-2.1-or-later / GPL-2.0+ / GPL-3.0+ / MIT / X11 | 基础 Linux 用户态、初始化进程、虚拟显示与轻量窗口管理器 |

---

## 3. 可选自动 HTTPS 反代镜像（`chime-caddy`）

当离线交付包附带自动 HTTPS 反代镜像 `images/chime-caddy.tar`（`caddy:2.10.2-alpine`）时，其中包含以下主要开源组件（完整精确清单见交付包内 `THIRD_PARTY_PACKAGES.txt`）：
- **Caddy 2.10.2**：Apache-2.0，Copyright 2015 Matthew Holt and The Caddy Authors，https://github.com/caddyserver/caddy
- **BusyBox**（Alpine Linux 基础工具集）：GPL-2.0-only，https://busybox.net/
- **musl**（Alpine C 运行库）：MIT，https://musl.libc.org/

---

## 4. GPL / LGPL 组件对应源代码书面要约（Written Offer for Corresponding Source）

依据 GNU GPL v2 第 3(b) 条、GNU GPL v3 第 6(b) 条与 GNU LGPL v3 第 4 条的规定：

- 对于随交付镜像与离线部署包（`chime-gateway`、`chime-runtime-base` 以及随包附带的 `chime-caddy`）一并分发的全部 GPL 与 LGPL 开源软件包，分发方承诺：**自对应版本最后一次分发之日起至少 3 年内**，任何合法取得对应交付镜像或离线部署包的接收方，均可依据交付渠道公示的版权方联系邮箱或书面通讯地址提出书面请求，以不超过实际物理存储介质及合理传输成本的费用，获取上述组件对应精确版本的完整机器可读源代码（Corresponding Source）及构建控制脚本。
- 每次正式离线打包生成的精确包名与版本列表保存在交付包根目录 `THIRD_PARTY_PACKAGES.txt`，镜像内同时保留 `/usr/share/doc/*/copyright`。上述 Debian 与 Alpine 软件包的上游发行版原始归档亦可在 Debian Snapshot（https://snapshot.debian.org/）及 Alpine Git（https://gitlab.alpinelinux.org/alpine/aports）核对。

---

## 5. 宽松许可的主要开源依赖

| 类别 | 组件 | 许可证与归属 | 用途 |
| :--- | :--- | :--- | :--- |
| 服务端 | Axum / Tokio / Tower / Hyper | MIT | 异步网络运行时与 HTTP/WebSocket 框架 |
| 服务端 | `rusqlite` + bundled `libsqlite3`（含 Zetetic 加密扩展） | MIT / BSD-3-Clause（Copyright Zetetic LLC） | 嵌入式只读与本地状态数据库引擎 |
| 服务端 | `openssl-src` / `ring`（0.17.14） / `argon2` | Apache-2.0（OpenSSL）/ ISC / MIT | TLS、AES-256-GCM、ECDH-P256、Ed25519、Argon2id 与 WebAuthn 验签 |
| 服务端 | `reqwest` / `rustls` | MIT OR Apache-2.0 | 外发推送与媒体回源 HTTP 客户端 |
| 服务端 | `calamine` / `quick-xml` / `zip` | MIT | 办公文档与压缩包流式安全预览 |
| 服务端 | `png` / `jpeg-encoder` / `zstd` | MIT OR Apache-2.0 | 图像编解码与帧解压 |
| 客户端 | Svelte 5 / Vite / Vitest / Workbox | MIT | 前端框架、构建工具与 PWA 静态缓存 |
| 客户端 | Liquid Glass UI | MIT（上游 `868fd3a1a9a08cc51ad6b99545fc81614a2ce131`） | 按需加载的桌面玻璃渲染效果（许可文本内置于静态资源） |
| 客户端 | `@tanstack/svelte-virtual` | MIT | 虚拟滚动列表 |
| 客户端 | `pdfjs-dist`（`4.10.38`） / `docx-preview`（`0.4.1`） | Apache-2.0（Mozilla Foundation 等） | 离线 PDF 与 Word 文档隔离渲染 |
| 客户端 | `jszip`（`3.10.2`） | MIT | 客户端解析 DOCX 所需 ZIP 读取库 |

---

## 6. 第三方闭源软件与自定义资源声明

本仓库、Chime 交付镜像及在线演示站**不包含、也不分发任何第三方闭源桌面客户端安装包或第三方表情图片资源**。使用者在本地环境使用的第三方官方客户端软件与自行挂载的表情图片资源，其著作权与使用条款均归各自著作权人所有。
