# Chime 一键部署助手（桌面版）

面向 Windows 与 macOS 用户的图形化安装、升级与诊断工具，基于 **Tauri 2 + Rust + Svelte 5** 构建。

## 核心功能

1. **远程云服务器 / NAS 一键部署（SSH）**：
   - 纯 Rust 原生 SSH/SFTP 连接（支持密码与私钥，展示服务端主机指纹）；
   - 自动体检目标机器架构（`x86_64` / `arm64`）、内存与 Swap、磁盘、Docker 与 `80/443/6088` 端口占用；
   - 本地计算 SHA-256 并拦截架构不匹配的离线包或 `.deb` 安装包；
   - 支持自动安装 Docker（含国内阿里云镜像源选项）与自动补齐 2 GB Swap；
   - 全程进度条 + 实时日志 + 扫码后自动触发离线初始化同步；
   - 针对 1Panel / 宝塔 / Nginx Proxy Manager / Cloudflare Tunnel 自动生成填写对照卡片与 Nginx 配置片段。
2. **本机一键部署（Mac / Windows）**：
   - 自动识别本机 Docker Desktop / OrbStack 环境并完成导入与启动。
3. **日常维护工具**：
   - **一键无感升级网关**：上传轻量升级包并调用 `chime.sh upgrade`，保留全部数据与配置；
   - **一键诊断与状态**：自动脱敏密码与敏感 Token，一键复制诊断报告。

## 安全与隐私设计

- 本工具为**纯外壳部署器**，不包含任何闭源业务逻辑；
- SSH 密码、私钥口令与 Chime 网页密码仅在内存中用于当次连接与写入远程 `.env`（`0600` 权限），**绝不写入本地磁盘、配置文件或 `localStorage`**；
- 诊断日志与控制台输出自动屏蔽敏感环境变量字段。

## 本地开发与测试

```bash
# 安装前端依赖
npm install

# 运行核心引擎单元测试（Rust）
cargo test --manifest-path crates/deployer-core/Cargo.toml

# 前端类型检查、单测与构建
npm run check
npm test
npm run build

# 启动桌面端开发调试（需本机已安装 Rust 工具链）
npm run tauri dev
```
