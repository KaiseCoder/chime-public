# Chime 客户自检与网络锁死工具箱

本目录提供 3 组开源、零第三方依赖的自检脚本，方便你在自己的服务器上直接验证 Chime 的隔离权限、Web 安全配置以及零异常外连状态。

---

## 工具一览

| 工具 | 作用 | 是否需要 root |
| :--- | :--- | :---: |
| [verify-isolation.sh](verify-isolation.sh) | 读取 `docker inspect` 与目录权限，一键核验非 root、只读根文件系统、Capabilities、端口暴露与 `chime-init` 离线配置 | 需可调用 `docker` |
| [audit-web.py](audit-web.py) | 对你的 HTTPS 访问域名执行只读安全基线测试（响应头、跨站 WS 拦截、大包拦截、首屏体积与零外部 CDN 检查） | 否（仅需 Python 3） |
| [egress-lockdown/watch-egress.sh](egress-lockdown/watch-egress.sh) | 实时观察 `chime-gateway` 的网络连接与出站流量 | 需要 `sudo`（调用 `nsenter`/`tcpdump`） |
| [egress-lockdown/docker-compose.offline-gw.yml](egress-lockdown/docker-compose.offline-gw.yml) | **方式 A**：把 `chime-gateway` 切入 Docker `internal: true` 纯离线网络（无外网路由，重启持久生效） | 否 |
| [egress-lockdown/lockdown-egress.sh](egress-lockdown/lockdown-egress.sh) | **方式 B**：通过宿主机 `iptables` 的 `DOCKER-USER` 链封锁 `chime-gateway` 全部公网出站，或仅放行你指定的推送地址 | 需要 `sudo` |

---

## 1. 核验容器权限与隔离配置

在你的 Chime 部署目录下执行（如容器改了名，可传 `--gateway` / `--runtime`）：

```bash
bash tools/verify-isolation.sh --dir /你的部署目录
```

全部通过时会输出 `ALL CHECKS PASSED`。

---

## 2. 公网 Web 安全基线与零外部 CDN 自检

可在任意能访问你域名的电脑或服务器上运行（纯只读检测，不会修改任何数据）：

```bash
python3 tools/audit-web.py --public-url https://chat.example.com
```

---

## 3. 验证并锁定 `chime-gateway` 零异常外连

因为 `chime-gateway` 与 `chime-runtime` 之间只通过本机挂载目录与 Unix Socket 通信，**彻底切断 `chime-gateway` 的公网出站不会影响 `chime-runtime` 正常收发消息**，网页端聊天、查看本地图片与文档、远程扫码均可正常使用（仅主动停用外部推送与远端未缓存头像/表情回源）。

### 3.1 先实时查看当前网关对外连接

```bash
sudo bash tools/egress-lockdown/watch-egress.sh
```

在浏览器里打开 Chime 正常收发消息，观察终端输出：在未配置外部推送时，网关仅存在来自反向代理的 `:6088` 入站会话，无后台异常外连。

### 3.2 方式 A：Docker `internal: true` 纯离线网络（推荐反代也在 Docker 内的场景）

需要 Docker Compose v2.24.4+（支持 `!reset`）：

```bash
# 1. 创建无外网路由的隔离网络并把你的反代容器接进来
docker network create --internal chime-gw-offline
docker network connect chime-gw-offline <你的反代容器名>

# 2. 在 Chime 部署目录叠加纯离线网关配置重建 chime-gateway
docker compose \
  -f docker-compose.yml \
  -f /路径/tools/egress-lockdown/docker-compose.offline-gw.yml \
  up -d --no-deps --force-recreate chime-gateway
```

此时 `chime-gateway` 容器内没有任何公网默认路由，且重启后永久保持隔离；反代上游照常指向 `http://chime-gateway:6088`。

### 3.3 方式 B：宿主机 `DOCKER-USER` 防火墙（适用本机 127.0.0.1 反代或需放行推送白名单的场景）

```bash
# 档位 1：彻底封锁 chime-gateway 全部公网出站（极致离线验证）
sudo bash tools/egress-lockdown/lockdown-egress.sh apply --mode offline

# 档位 2：仅放行你指定的推送地址（可重复传多个 --allow），其余公网出站全部拦截
sudo bash tools/egress-lockdown/lockdown-egress.sh apply \
  --mode allowlist \
  --allow push.example.com \
  --allow 203.0.113.10/32

# 查看当前规则与拦截计数
sudo bash tools/egress-lockdown/lockdown-egress.sh status

# 一键恢复（清空本脚本创建的独立子链，不影响其他容器）
sudo bash tools/egress-lockdown/lockdown-egress.sh reset
```

> 注意事项：
> - 方式 B 绑定的是容器当前的 Docker 内网 IP。若执行 `docker compose up -d --force-recreate` 重建容器导致 IP 变化，重新执行一次 `apply` 即可刷新规则。
> - 若容器同时分配了 IPv6 地址且宿主机启用了 `ip6tables DOCKER-USER` 链，脚本会自动同步封锁 IPv6 出站；若宿主机未启用 `ip6tables`，脚本会给出明确告警提示。
> - `allowlist` 模式按执行当时的 DNS 解析结果放行 IP；Apple Push / FCM / Bark 官方等使用 CDN 的推送域名 IP 可能会定期轮换，如后续推送失效，重跑一次 `apply` 刷新即可（或优先使用自建固定 IP 推送服务）。
