# 第三方开源组件许可声明（Third-Party Notices）

本公开仓的文档、自检脚本与 `security-samples/` 样本遵循根目录 [LICENSE](LICENSE)（MIT）。Chime 客户端静态资源与服务端运行镜像同时使用或动态链接了以下第三方开源软件与字体，在此统一列出对应的许可证与归属信息。

---

## 1. 弱 Copyleft 与特殊许可组件

### 1.1 libde265（LGPL-3.0-or-later）
- **用途**：`chime-gateway` 在 Linux 发行镜像中通过系统动态库（`libde265.so.0`，由 Debian Bookworm 官方仓库 `libde265-0` 提供）执行进程内 HEVC 静态图像帧解码。
- **许可证**：GNU Lesser General Public License v3.0 or later（LGPL-3.0-or-later）。
- **上游项目与源码**：https://github.com/strukturag/libde265 与 Debian `libde265` 源码包（可通过 `apt-get source libde265` 或 Debian snapshot 获取对应发行版本的完整源码）。
- **用户替换说明**：`chime-gateway` 与 `libde265` 之间采用动态链接（`libde265.so.0`）。使用者可按 LGPL-3.0 第 4 条自由替换容器或宿主机内的兼容版本 `libde265.so.0`。交付镜像内完整保留 `/usr/share/doc/libde265-0/copyright` 与 `/usr/share/common-licenses/` 许可文本。

### 1.2 noVNC（`@novnc/novnc` · MPL-2.0）
- **用途**：前端按需加载的远程桌面浏览器客户端组件。
- **许可证**：Mozilla Public License 2.0（MPL-2.0）。
- **上游项目**：https://github.com/novnc/noVNC
- **说明**：直接引用未修改的官方 npm 发布包 `@novnc/novnc`，遵循 MPL-2.0 源代码与声明要求。

### 1.3 自托管开源字体（SIL Open Font License 1.1）
以下字体随前端静态包按需分片分发（不依赖外部 CDN），各字体目录内均附带完整的 `LICENSE` / `OFL.txt` 许可文本：
- **Inter Variable**（`@fontsource-variable/inter`）：SIL OFL 1.1，https://rsms.me/inter/
- **Noto Sans SC Variable（思源黑体）**（`@fontsource-variable/noto-sans-sc`）：SIL OFL 1.1，https://github.com/notofonts/noto-cjk
- **LXGW WenKai Screen GB（霞鹜文楷屏幕阅读版）**（`lxgw-wenkai-screen-webfont`）：SIL OFL 1.1，https://github.com/lxgw/LxgwWenKai-Screen

---

## 2. 宽松许可的主要开源依赖

| 类别 | 组件 | 许可证 | 用途 |
| :--- | :--- | :--- | :--- |
| 服务端 | Axum / Tokio / Tower / Hyper | MIT | 异步网络运行时与 HTTP/WebSocket 框架 |
| 服务端 | OpenSSL / ring / argon2 | Apache-2.0 / ISC / MIT | TLS、AES-256-GCM、ECDH-P256、Ed25519、Argon2id 与 WebAuthn 验签 |
| 服务端 | reqwest / rustls | MIT OR Apache-2.0 | 外发推送与媒体回源 HTTP 客户端 |
| 服务端 | calamine / quick-xml / zip | MIT | 办公文档与压缩包流式安全预览 |
| 服务端 | png / jpeg-encoder / zstd | MIT OR Apache-2.0 | 图像编解码与帧压缩 |
| 客户端 | Svelte 5 / Vite / Vitest / Workbox | MIT | 前端框架、构建工具与 PWA 静态缓存 |
| 客户端 | `@tanstack/svelte-virtual` | MIT | 虚拟滚动列表 |
| 客户端 | `pdfjs-dist` / `docx-preview` | Apache-2.0 | 离线 PDF 与 Word 文档隔离渲染 |
| 客户端 | `jszip` | MIT | 客户端解析 DOCX 所需 ZIP 读取库 |

---

## 3. 第三方闭源软件声明

本仓库、Chime 交付镜像及在线演示站**不包含、也不分发任何第三方闭源桌面客户端安装包或专有资源**。使用者在本地环境使用的第三方官方客户端软件，其著作权与使用条款均归原软件著作权人所有。
