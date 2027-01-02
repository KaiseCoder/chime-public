use crate::model::{DeployConfig, ProbeReport, ProxyMode, UninstallOptions};
use crate::validate::{env_quote_single, extract_host_without_port, shell_quote};
use rand::RngCore;

pub fn generate_cookie_secret_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn render_caddyfile(domain: &str, gateway_name: &str) -> String {
    format!(
        "# 由 Chime 部署助手自动生成\n{{\n    admin off\n}}\n\n{domain} {{\n    reverse_proxy {gateway_name}:6088 {{\n        flush_interval -1\n    }}\n}}\n"
    )
}

pub fn render_override_yml(
    config: &DeployConfig,
    gateway_name: &str,
    caddy_name: &str,
    caddy_image: &str,
    bind_port: u16,
) -> String {
    match config.proxy_mode {
        ProxyMode::AutoCaddy => format!(
            "# 由 Chime 部署助手自动生成\n# 方式 1：内置 Caddy 自动 HTTPS 反向代理\nservices:\n  chime-caddy:\n    image: ${{CHIME_CADDY_IMAGE:-{caddy_image}}}\n    container_name: ${{CHIME_CADDY_CONTAINER:-{caddy_name}}}\n    restart: unless-stopped\n    depends_on:\n      chime-gateway:\n        condition: service_healthy\n    read_only: true\n    mem_limit: \"128m\"\n    pids_limit: 64\n    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE\n    security_opt:\n      - no-new-privileges:true\n    ulimits:\n      core: 0\n    tmpfs:\n      - /tmp:rw,noexec,nosuid,size=16m\n    environment:\n      - TZ=Asia/Shanghai\n      - XDG_DATA_HOME=/data\n      - XDG_CONFIG_HOME=/config\n    ports:\n      - \"80:80\"\n      - \"443:443\"\n    volumes:\n      - ./caddy/Caddyfile:/etc/caddy/Caddyfile:ro\n      - ./data/caddy/data:/data:rw\n      - ./data/caddy/config:/config:rw\n    networks:\n      - chime-internal\n    logging:\n      driver: json-file\n      options:\n        max-size: \"10m\"\n        max-file: \"3\"\n"
        ),
        ProxyMode::LocalReverseProxy => format!(
            "# 由 Chime 部署助手自动生成\n# 方式 2：绑定本机回环地址 127.0.0.1\nservices:\n  chime-gateway:\n    container_name: ${{CHIME_GATEWAY_CONTAINER:-{gateway_name}}}\n    ports:\n      - \"127.0.0.1:${{WEB_BIND_PORT:-{bind_port}}}:6088\"\n"
        ),
        ProxyMode::LanDirect => {
            let bind_host = config.lan_bind_ip.trim();
            format!(
                "# 由 Chime 部署助手自动生成\n# 方式 2b：绑定指定内网网卡（{bind_host}）\nservices:\n  chime-gateway:\n    container_name: ${{CHIME_GATEWAY_CONTAINER:-{gateway_name}}}\n    ports:\n      - \"{bind_host}:${{WEB_BIND_PORT:-{bind_port}}}:6088\"\n"
            )
        }
        ProxyMode::DockerProxyNet => {
            let net = config.proxy_network.trim();
            format!(
                "# 由 Chime 部署助手自动生成\n# 方式 3：加入 Docker 外部反代网络\nservices:\n  chime-gateway:\n    networks:\n      - chime-internal\n      - proxy-net\n\nnetworks:\n  proxy-net:\n    name: ${{PROXY_NETWORK:-{net}}}\n    external: true\n"
            )
        }
    }
}

pub fn render_env_file(
    config: &DeployConfig,
    normalized_url: &str,
    cookie_secret_hex: &str,
    runtime_name: &str,
    gateway_name: &str,
    caddy_name: &str,
    gateway_image: &str,
    caddy_image: &str,
    bind_port: u16,
) -> String {
    let quoted_pw = env_quote_single(&config.web_password);
    let proxy_net = if config.proxy_network.trim().is_empty() {
        "proxy"
    } else {
        config.proxy_network.trim()
    };
    let web_bind_host = if config.proxy_mode == ProxyMode::LanDirect && !config.lan_bind_ip.trim().is_empty() {
        config.lan_bind_ip.trim()
    } else {
        "127.0.0.1"
    };
    format!(
        "# =====================================================================\n\
         # Chime 配置文件（权限 0600，请勿提交到仓库）\n\
         # =====================================================================\n\n\
         WEB_PASSWORD={quoted_pw}\n\
         WEB_COOKIE_SECRET={cookie_secret_hex}\n\
         WEB_PUBLIC_URL={normalized_url}\n\
         TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16\n\
         TRUST_CF_HEADERS=false\n\
         WEB_TOTP_ISSUER=Chime\n\
         WEB_TOTP_ACCOUNT=admin\n\
         WEB_E2E_MODE=auto\n\n\
         # 容器、镜像与反代参数\n\
         CHIME_RUNTIME_CONTAINER={runtime_name}\n\
         CHIME_GATEWAY_CONTAINER={gateway_name}\n\
         CHIME_CADDY_CONTAINER={caddy_name}\n\
         CHIME_GATEWAY_IMAGE={gateway_image}\n\
         CHIME_CADDY_IMAGE={caddy_image}\n\
         PROXY_NETWORK={proxy_net}\n\
         WEB_BIND_HOST={web_bind_host}\n\
         WEB_BIND_PORT={bind_port}\n\n\
         # 消息过滤与推送策略\n\
         DEFAULT_MUTE_GROUPS=true\n\
         NOTIFY_AT_ME=true\n\
         NOTIFY_AT_ALL=true\n\
         NOTIFY_PRIVATE=true\n\
         NOTIFY_OFFLINE=true\n\
         COOLDOWN_SECONDS=2\n\
         KEYWORDS=\n\
         NOTIFY_ALLOW_IDS=\n\
         NOTIFY_BLOCK_IDS=\n\
         PUSH_PRIVACY_MODE=false\n\n\
         # 外部推送通道\n\
         SERVERCHAN_SENDKEY=\n\
         MEOW_URL=\n\
         BARK_URL=\n\
         PUSHPLUS_TOKEN=\n"
    )
}

pub fn build_remote_probe_script(install_dir: &str) -> String {
    let dir_q = shell_quote(install_dir);
    format!(
        r#"#!/usr/bin/env bash
set -u
os_name="$(uname -s 2>/dev/null || echo unknown)"
arch="$(uname -m 2>/dev/null || echo unknown)"
os_pretty="$os_name"
if [ -r /etc/os-release ]; then
  os_pretty="$(awk -F= '/^PRETTY_NAME=/{{gsub(/"/,"",$2); print $2; exit}}' /etc/os-release 2>/dev/null || echo "$os_name")"
fi
mem_mb=0
swap_mb=0
if [ -r /proc/meminfo ]; then
  mem_mb="$(awk '/^MemTotal:/{{printf "%d", $2/1024; exit}}' /proc/meminfo 2>/dev/null || echo 0)"
  swap_mb="$(awk '/^SwapTotal:/{{printf "%d", $2/1024; exit}}' /proc/meminfo 2>/dev/null || echo 0)"
fi
check_dir={dir_q}
mkdir -p "$check_dir" 2>/dev/null || check_dir="$HOME"
disk_mb="$(df -Pm "$check_dir" 2>/dev/null | awk 'NR==2{{print $4}}' || echo 0)"
docker_installed=0
docker_running=0
compose_v2=0
if command -v docker >/dev/null 2>&1; then
  docker_installed=1
  if docker info >/dev/null 2>&1; then
    docker_running=1
  fi
  if docker compose version >/dev/null 2>&1; then
    compose_v2=1
  fi
fi
port_in_use() {{
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnH "sport = :${{p}}" 2>/dev/null | grep -q . && echo 1 || echo 0
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tln 2>/dev/null | awk '{{print $4}}' | grep -Eq "[:.]${{p}}$" && echo 1 || echo 0
  else
    echo 0
  fi
}}
p80="$(port_in_use 80)"
p443="$(port_in_use 443)"
p6088="$(port_in_use 6088)"
is_root=0
[ "$(id -u)" = "0" ] && is_root=1
has_sudo=0
command -v sudo >/dev/null 2>&1 && has_sudo=1
lan_ips=""
if command -v hostname >/dev/null 2>&1; then
  lan_ips="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.)' | paste -sd ',' - || true)"
fi
docker_nets=""
if [ "$docker_running" = "1" ]; then
  docker_nets="$(docker network ls --format '{{{{.Name}}}}' 2>/dev/null | paste -sd ',' - || true)"
fi
existing=""
for d in {dir_q}/Chime-* /opt/chime/Chime-* "$HOME"/chime/Chime-*; do
  [ -d "$d" ] && [ -f "$d/.env" ] && existing="${{existing}}${{existing:+,}}$d"
done
printf 'OS_NAME=%s\nOS_PRETTY=%s\nARCH=%s\nMEM_MB=%s\nSWAP_MB=%s\nDISK_MB=%s\nDOCKER_INSTALLED=%s\nDOCKER_RUNNING=%s\nCOMPOSE_V2=%s\nPORT_80=%s\nPORT_443=%s\nPORT_6088=%s\nIS_ROOT=%s\nHAS_SUDO=%s\nLAN_IPS=%s\nDOCKER_NETS=%s\nEXISTING_DIRS=%s\n' \
  "$os_name" "$os_pretty" "$arch" "$mem_mb" "$swap_mb" "$disk_mb" \
  "$docker_installed" "$docker_running" "$compose_v2" \
  "$p80" "$p443" "$p6088" "$is_root" "$has_sudo" \
  "$lan_ips" "$docker_nets" "$existing"
"#
    )
}

pub fn parse_probe_output(raw: &str, ssh_fingerprint: Option<String>) -> ProbeReport {
    let mut os_name = String::from("Linux");
    let mut os_pretty = String::from("Linux");
    let mut arch = String::from("unknown");
    let mut mem_total_mb = 0;
    let mut swap_total_mb = 0;
    let mut disk_avail_mb = 0;
    let mut docker_installed = false;
    let mut docker_running = false;
    let mut compose_v2 = false;
    let mut port_80_in_use = false;
    let mut port_443_in_use = false;
    let mut port_6088_in_use = false;
    let mut is_root = false;
    let mut has_sudo = false;
    let mut lan_ips = Vec::new();
    let mut docker_networks = Vec::new();
    let mut existing_install_dirs = Vec::new();

    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "OS_NAME" => os_name = v.to_string(),
            "OS_PRETTY" => os_pretty = v.to_string(),
            "ARCH" => arch = v.to_string(),
            "MEM_MB" => mem_total_mb = v.parse().unwrap_or(0),
            "SWAP_MB" => swap_total_mb = v.parse().unwrap_or(0),
            "DISK_MB" => disk_avail_mb = v.parse().unwrap_or(0),
            "DOCKER_INSTALLED" => docker_installed = v == "1",
            "DOCKER_RUNNING" => docker_running = v == "1",
            "COMPOSE_V2" => compose_v2 = v == "1",
            "PORT_80" => port_80_in_use = v == "1",
            "PORT_443" => port_443_in_use = v == "1",
            "PORT_6088" => port_6088_in_use = v == "1",
            "IS_ROOT" => is_root = v == "1",
            "HAS_SUDO" => has_sudo = v == "1",
            "LAN_IPS" => {
                lan_ips = v.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect();
            }
            "DOCKER_NETS" => {
                docker_networks = v.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect();
            }
            "EXISTING_DIRS" => {
                for item in v.split(',').filter(|s| !s.is_empty()) {
                    if !existing_install_dirs.contains(&item.to_string()) {
                        existing_install_dirs.push(item.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    let is_macos = os_name.eq_ignore_ascii_case("Darwin");
    let is_windows = os_name.to_ascii_lowercase().contains("windows");

    ProbeReport {
        os_name,
        os_pretty,
        arch,
        is_macos,
        is_windows,
        mem_total_mb,
        swap_total_mb,
        disk_avail_mb,
        docker_installed,
        docker_running,
        compose_v2,
        port_80_in_use,
        port_443_in_use,
        port_6088_in_use,
        is_root,
        has_sudo,
        lan_ips,
        docker_networks,
        existing_install_dirs,
        ssh_fingerprint,
    }
}

pub fn build_remote_deploy_script(
    install_dir: &str,
    bundle_remote_path: &str,
    deb_remote_path: &str,
    env_remote_path: &str,
    override_remote_path: &str,
    caddyfile_remote_path: Option<&str>,
    config: &DeployConfig,
    expected_arch: &str,
) -> String {
    let install_dir_q = shell_quote(install_dir);
    let bundle_q = shell_quote(bundle_remote_path);
    let deb_q = shell_quote(deb_remote_path);
    let env_q = shell_quote(env_remote_path);
    let override_q = shell_quote(override_remote_path);
    let caddy_q = caddyfile_remote_path.map(shell_quote).unwrap_or_else(|| "''".into());
    let auto_docker = if config.auto_install_docker { "1" } else { "0" };
    let cn_mirror = if config.docker_use_cn_mirror { "1" } else { "0" };
    let auto_swap = if config.auto_create_swap { "1" } else { "0" };
    let is_auto_caddy = if config.proxy_mode == ProxyMode::AutoCaddy { "1" } else { "0" };
    let expected_arch_q = shell_quote(expected_arch);
    let domain = extract_host_without_port(&config.public_url);
    let domain_q = shell_quote(&domain);

    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
stage() {{ printf '@@CHIME_STAGE:%s:%s:%s\n' "$1" "$2" "$3"; }}
run_root() {{
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    echo "ERROR: 需要 root 或 sudo 权限：$*" >&2
    exit 1
  fi
}}

stage "prepare" 5 "检查远程环境与权限..."
INSTALL_BASE={install_dir_q}
BUNDLE_FILE={bundle_q}
DEB_FILE={deb_q}
ENV_TMP={env_q}
OVERRIDE_TMP={override_q}
CADDY_TMP={caddy_q}
EXPECTED_ARCH={expected_arch_q}

mkdir -p "$INSTALL_BASE"

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  if [ "{auto_docker}" != "1" ]; then
    echo "ERROR: 远程服务器未安装 Docker 或 Docker Compose v2" >&2
    exit 1
  fi
  stage "docker" 10 "正在安装 Docker Engine 与 Compose v2..."
  command -v curl >/dev/null 2>&1 || {{ echo "ERROR: 缺少 curl，请先安装 curl" >&2; exit 1; }}
  if [ "{cn_mirror}" = "1" ]; then
    run_root sh -c 'curl -fsSL https://get.docker.com | DOWNLOAD_URL=https://mirrors.aliyun.com/docker-ce sh -s docker --mirror Aliyun'
  else
    run_root sh -c 'curl -fsSL https://get.docker.com | sh'
  fi
  command -v systemctl >/dev/null 2>&1 && run_root systemctl enable --now docker >/dev/null 2>&1 || true
fi
docker info >/dev/null 2>&1 || {{ echo "ERROR: Docker 守护进程未启动或当前用户无权访问" >&2; exit 1; }}

if [ "{auto_swap}" = "1" ] && [ -r /proc/meminfo ]; then
  mem_kb="$(awk '/^MemTotal:/{{print $2; exit}}' /proc/meminfo || echo 0)"
  swap_kb="$(awk '/^SwapTotal:/{{print $2; exit}}' /proc/meminfo || echo 0)"
  avail_mb="$(df -Pm "$INSTALL_BASE" 2>/dev/null | awk 'NR==2{{print $4}}' || echo 0)"
  if [ "$mem_kb" -lt 2250000 ] && [ "${{swap_kb:-0}}" -eq 0 ] && [ ! -e /swapfile ] && [ "${{avail_mb:-0}}" -ge 6144 ]; then
    stage "swap" 18 "内存较小，正在创建 2 GB 虚拟内存（/swapfile）..."
    if command -v fallocate >/dev/null 2>&1; then
      run_root fallocate -l 2G /swapfile || run_root dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
    else
      run_root dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
    fi
    run_root chmod 600 /swapfile
    run_root mkswap /swapfile >/dev/null
    run_root swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab 2>/dev/null || printf '/swapfile none swap sw 0 0\n' | run_root tee -a /etc/fstab >/dev/null
  fi
fi

stage "extract" 26 "正在解压并校验离线部署包完整性..."
cd "$INSTALL_BASE"
PKG_DIR="$(set +o pipefail; tar -tzf "$BUNDLE_FILE" | head -n 1 | cut -d/ -f1)"
[ -n "$PKG_DIR" ] || {{ echo "ERROR: 无法识别部署包目录" >&2; exit 1; }}
tar -xzf "$BUNDLE_FILE" -C "$INSTALL_BASE"
TARGET_DIR="$INSTALL_BASE/$PKG_DIR"
[ -f "$TARGET_DIR/SHA256SUMS" ] || {{ echo "ERROR: 部署包缺少 SHA256SUMS" >&2; exit 1; }}
cd "$TARGET_DIR"
sha256sum -c SHA256SUMS

if command -v dpkg-deb >/dev/null 2>&1; then
  deb_arch="$(dpkg-deb -f "$DEB_FILE" Architecture 2>/dev/null || true)"
  if [ -n "$deb_arch" ] && [ "$deb_arch" != "$EXPECTED_ARCH" ] && [ "$deb_arch" != "all" ]; then
    echo "ERROR: 客户端 .deb 架构为 $deb_arch，与目标架构 $EXPECTED_ARCH 不符" >&2
    exit 1
  fi
fi
mkdir -p runtime/vendor
rm -f runtime/vendor/*.deb
mv -f "$DEB_FILE" runtime/vendor/client.deb

IFS= read -r GW_IMG < gateway-image.txt; GW_IMG="$(printf '%s' "$GW_IMG" | tr -d '\r')"
IFS= read -r BASE_IMG < runtime-base-image.txt; BASE_IMG="$(printf '%s' "$BASE_IMG" | tr -d '\r')"
VER="${{GW_IMG#chime-gateway:}}"
RT_IMG="chime-runtime:${{VER}}"

stage "images" 42 "正在离线导入网关与运行底座镜像..."
docker load -i images/chime-gateway.tar
docker load -i images/chime-runtime-base.tar
if [ "{is_auto_caddy}" = "1" ] && [ -f images/chime-caddy.tar ]; then
  docker load -i images/chime-caddy.tar
fi

stage "build_runtime" 62 "正在打包本地运行镜像 $RT_IMG..."
docker build --pull=false --build-arg "RUNTIME_BASE_IMAGE=$BASE_IMG" -t "$RT_IMG" "$TARGET_DIR/runtime"

stage "config" 74 "正在写入安全配置与权限..."
install -m 0600 "$ENV_TMP" "$TARGET_DIR/.env"
rm -f "$ENV_TMP"
if [ -n "$GW_IMG" ]; then
  sed -i "s|^CHIME_GATEWAY_IMAGE=.*|CHIME_GATEWAY_IMAGE=$GW_IMG|" "$TARGET_DIR/.env"
fi
install -m 0644 "$OVERRIDE_TMP" "$TARGET_DIR/docker-compose.override.yml"
rm -f "$OVERRIDE_TMP"
if [ "{is_auto_caddy}" = "1" ] && [ -n "$CADDY_TMP" ] && [ -f "$CADDY_TMP" ]; then
  mkdir -p "$TARGET_DIR/caddy" "$TARGET_DIR/data/caddy/data" "$TARGET_DIR/data/caddy/config"
  chmod 700 "$TARGET_DIR/data/caddy" "$TARGET_DIR/data/caddy/data" "$TARGET_DIR/data/caddy/config"
  install -m 0644 "$CADDY_TMP" "$TARGET_DIR/caddy/Caddyfile"
  rm -f "$CADDY_TMP"
fi

mkdir -p "$TARGET_DIR/data/runtime" "$TARGET_DIR/data/app/media_cache"
chmod 700 "$TARGET_DIR/data/runtime" "$TARGET_DIR/data/app" "$TARGET_DIR/data/app/media_cache"
if [ "$(id -u)" -eq 0 ]; then
  chown -R 1001:1001 "$TARGET_DIR/data/runtime" "$TARGET_DIR/data/app"
elif [ "$(id -u):$(id -g)" != "1001:1001" ]; then
  run_root chown -R 1001:1001 "$TARGET_DIR/data/runtime" "$TARGET_DIR/data/app"
fi

if [ ! -s /etc/machine-id ]; then
  if [ -d /etc/machine-id ]; then
    run_root rmdir /etc/machine-id || true
  fi
  if [ -r /proc/sys/kernel/random/uuid ]; then
    tr -d '-' < /proc/sys/kernel/random/uuid | run_root tee /etc/machine-id >/dev/null
    run_root chmod 444 /etc/machine-id
  fi
fi

stage "start" 84 "正在启动 Chime 容器服务..."
UP_ARGS=(up -d --remove-orphans)
if docker compose up --help 2>&1 | grep -q -- '--pull'; then
  UP_ARGS+=(--pull never)
fi
docker compose "${{UP_ARGS[@]}}"

stage "health" 92 "正在等待网关健康检查通过..."
GW_NAME="$(awk -F= '/^CHIME_GATEWAY_CONTAINER=/{{print $2; exit}}' "$TARGET_DIR/.env" | tr -d '\r')"
GW_NAME="${{GW_NAME:-chime-gateway}}"
for _ in $(seq 1 30); do
  st="$(docker inspect --format '{{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{else}}}}{{{{.State.Status}}}}{{{{end}}}}' "$GW_NAME" 2>/dev/null || true)"
  if [ "$st" = "healthy" ]; then
    break
  fi
  sleep 2
done

if [ "{is_auto_caddy}" = "1" ] && command -v getent >/dev/null 2>&1; then
  resolved="$(getent ahosts {domain_q} 2>/dev/null | awk '{{print $1}}' | sort -u | paste -sd ' ' - || true)"
  printf 'DNS_RESOLVED=%s\n' "$resolved"
fi

rm -f "$BUNDLE_FILE"
printf 'CHIME_INSTALL_DIR=%s\n' "$TARGET_DIR"
stage "ready" 100 "服务已启动！请打开网页完成扫码登录"
"#
    )
}

pub fn build_remote_init_check_script(install_dir: &str) -> String {
    let dir_q = shell_quote(install_dir);
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
cd {dir_q}
if [ -f scripts/auto-init-watcher.sh ]; then
  bash scripts/auto-init-watcher.sh --project-dir {dir_q} --once --restart-gateway
else
  docker compose --profile tools run --rm chime-init
  docker compose restart chime-gateway
fi
"#
    )
}

pub fn build_remote_upgrade_script(install_dir: &str, remote_upgrade_tar: &str) -> String {
    let dir_q = shell_quote(install_dir);
    let tar_q = shell_quote(remote_upgrade_tar);
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
cd {dir_q}
printf '@@CHIME_STAGE:upgrade:30:正在执行无感升级...\n'
bash chime.sh upgrade {tar_q}
rm -f {tar_q}
printf '@@CHIME_STAGE:upgrade_done:100:升级完成\n'
"#
    )
}

pub fn build_remote_doctor_script(install_dir: &str) -> String {
    let dir_q = shell_quote(install_dir);
    format!(
        r#"#!/usr/bin/env bash
set -u
cd {dir_q} || exit 1
echo "=== STATUS ==="
bash chime.sh status 2>&1 || true
echo "=== DOCTOR ==="
bash chime.sh doctor 2>&1 || true
"#
    )
}

pub fn build_remote_uninstall_script(install_dir: &str, opts: &UninstallOptions) -> String {
    let dir_q = shell_quote(install_dir);
    let down_block = if opts.purge_data {
        r#"docker compose down -v --remove-orphans || true
stage "purge_data" 50 "正在清理本地数据与配置..."
rm -rf "$TARGET_DIR/data" "$TARGET_DIR/.env""#
    } else {
        "docker compose down --remove-orphans || true"
    };
    let images_block = if opts.remove_images {
        r#"stage "remove_images" 75 "正在清理 Chime 相关 Docker 镜像..."
imgs="$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E '^(chime-gateway|chime-runtime|chime-runtime-base):' | sort -u || true)"
if [ -n "$imgs" ]; then
  while IFS= read -r img; do
    [ -n "$img" ] && docker rmi -f "$img" || true
  done <<< "$imgs"
fi"#
    } else {
        ""
    };
    let remove_dir_block = if opts.remove_dir && opts.purge_data {
        r#"stage "remove_dir" 90 "正在删除安装目录..."
case "$TARGET_DIR" in
  ""|"/"|"/opt"|"/root"|"/home"|"$HOME")
    echo "ERROR: 拒绝删除受保护目录：$TARGET_DIR" >&2
    exit 1
    ;;
esac
slash_count="$(printf '%s' "$TARGET_DIR" | tr -cd '/' | wc -c)"
if [ "$slash_count" -lt 2 ]; then
  echo "ERROR: 安装目录层级过浅，已拒绝删除：$TARGET_DIR" >&2
  exit 1
fi
cd /tmp
rm -rf "$TARGET_DIR""#
    } else {
        ""
    };

    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
stage() {{ printf '@@CHIME_STAGE:%s:%s:%s\n' "$1" "$2" "$3"; }}

TARGET_DIR={dir_q}
[ -d "$TARGET_DIR" ] || {{ echo "ERROR: 安装目录不存在：$TARGET_DIR" >&2; exit 1; }}
if [ ! -f "$TARGET_DIR/docker-compose.yml" ] && [ ! -f "$TARGET_DIR/.env" ] && [ ! -f "$TARGET_DIR/gateway-image.txt" ]; then
  echo "ERROR: $TARGET_DIR 不像有效的 Chime 安装目录，已安全中止" >&2
  exit 1
fi

cd "$TARGET_DIR"
stage "stop" 20 "正在停止监听与移除 Chime 容器..."
if [ -f "$TARGET_DIR/scripts/auto-init-watcher.sh" ]; then
  bash "$TARGET_DIR/scripts/auto-init-watcher.sh" --project-dir "$TARGET_DIR" --stop >/dev/null 2>&1 || true
fi

{down_block}
{images_block}
{remove_dir_block}

stage "uninstall_done" 100 "卸载与清理完成"
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DeployTarget, SshAuthKind, SshTarget, TargetKind};

    fn sample_config(mode: ProxyMode) -> DeployConfig {
        DeployConfig {
            target: DeployTarget {
                kind: TargetKind::RemoteSsh,
                ssh: Some(SshTarget {
                    host: "198.51.100.10".into(),
                    port: 22,
                    username: "root".into(),
                    auth_kind: SshAuthKind::Password,
                    password: "secret".into(),
                    private_key_path: String::new(),
                    passphrase: String::new(),
                }),
                install_dir: "/opt/chime".into(),
            },
            bundle_path: "bundle.tar.gz".into(),
            deb_path: "client.deb".into(),
            web_password: "My$StrongPassword123".into(),
            public_url: "https://chat.example.org".into(),
            proxy_mode: mode,
            bind_port: 6088,
            lan_bind_ip: "192.168.1.50".into(),
            proxy_network: "npm_net".into(),
            auto_install_docker: true,
            docker_use_cn_mirror: true,
            auto_create_swap: true,
        }
    }

    #[test]
    fn test_env_and_override_generation() {
        let cfg = sample_config(ProxyMode::AutoCaddy);
        let env_txt = render_env_file(
            &cfg,
            "https://chat.example.org",
            &"a".repeat(64),
            "chime-runtime",
            "chime-gateway",
            "chime-caddy",
            "chime-gateway:2.7.0",
            "caddy:2.10.2-alpine",
            6088,
        );
        assert!(env_txt.contains("WEB_PASSWORD='My$StrongPassword123'"));
        assert!(env_txt.contains("WEB_PUBLIC_URL=https://chat.example.org"));
        assert!(env_txt.contains("CHIME_GATEWAY_IMAGE=chime-gateway:2.7.0"));

        let ov = render_override_yml(&cfg, "chime-gateway", "chime-caddy", "caddy:2.10.2-alpine", 6088);
        assert!(ov.contains("NET_BIND_SERVICE"));
        assert!(ov.contains("80:80"));

        let cfg_lan = sample_config(ProxyMode::LanDirect);
        let ov_lan = render_override_yml(&cfg_lan, "chime-gateway", "chime-caddy", "caddy:2.10.2-alpine", 6088);
        assert!(ov_lan.contains("192.168.1.50:${WEB_BIND_PORT:-6088}:6088"));

        let cfg_net = sample_config(ProxyMode::DockerProxyNet);
        let ov_net = render_override_yml(&cfg_net, "chime-gateway", "chime-caddy", "caddy:2.10.2-alpine", 6088);
        assert!(ov_net.contains("${PROXY_NETWORK:-npm_net}"));
    }

    #[test]
    fn test_parse_probe_output() {
        let sample = "OS_NAME=Linux\nOS_PRETTY=Debian GNU/Linux 12\nARCH=x86_64\nMEM_MB=2048\nSWAP_MB=0\nDISK_MB=18000\nDOCKER_INSTALLED=1\nDOCKER_RUNNING=1\nCOMPOSE_V2=1\nPORT_80=0\nPORT_443=0\nPORT_6088=0\nIS_ROOT=1\nHAS_SUDO=1\nLAN_IPS=10.0.0.5\nDOCKER_NETS=bridge,proxy\nEXISTING_DIRS=/opt/chime/Chime-2.6.0\n";
        let report = parse_probe_output(sample, Some("SHA256:abc".into()));
        assert_eq!(report.arch, "x86_64");
        assert!(report.docker_running);
        assert_eq!(report.docker_networks, vec!["bridge", "proxy"]);
        assert_eq!(report.existing_install_dirs, vec!["/opt/chime/Chime-2.6.0"]);
    }

    #[test]
    fn test_build_remote_uninstall_script() {
        let s1 = build_remote_uninstall_script(
            "/opt/chime/Chime-2.7.0",
            &UninstallOptions {
                purge_data: false,
                remove_images: false,
                remove_dir: false,
            },
        );
        assert!(s1.contains("docker compose down --remove-orphans"));
        assert!(!s1.contains("docker compose down -v"));

        let s2 = build_remote_uninstall_script(
            "/opt/chime/Chime-2.7.0",
            &UninstallOptions {
                purge_data: true,
                remove_images: true,
                remove_dir: true,
            },
        );
        assert!(s2.contains("docker compose down -v --remove-orphans"));
        assert!(s2.contains("chime-gateway|chime-runtime|chime-runtime-base"));
        assert!(s2.contains("rm -rf \"$TARGET_DIR\""));
    }
}
