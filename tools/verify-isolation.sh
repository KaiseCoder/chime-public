#!/usr/bin/env bash
# =====================================================================
# Chime 容器隔离与运行权限一键核验脚本（只读，不修改任何系统状态）
# 用法：
#   bash tools/verify-isolation.sh
#   bash tools/verify-isolation.sh --gateway chime-gateway --runtime chime-runtime --dir /path/to/deploy
# =====================================================================
set -euo pipefail

GATEWAY_CONTAINER="chime-gateway"
RUNTIME_CONTAINER="chime-runtime"
DEPLOY_DIR=""

usage() {
    cat <<'EOF'
用法: bash tools/verify-isolation.sh [选项]

选项:
  --gateway <名称>   网关容器名（默认: chime-gateway）
  --runtime <名称>   运行容器名（默认: chime-runtime）
  --dir <目录>       Chime 部署目录（可选，额外核验 .env/data 权限与 compose 配置）
  -h, --help         显示本帮助
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --gateway)
            GATEWAY_CONTAINER="${2:-}"
            shift 2
            ;;
        --runtime)
            RUNTIME_CONTAINER="${2:-}"
            shift 2
            ;;
        --dir)
            DEPLOY_DIR="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "未知参数: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '\033[1;32m[PASS]\033[0m %s\n' "$*"
}

warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    printf '\033[1;33m[WARN]\033[0m %s\n' "$*"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"
}

info() {
    printf '\033[1;34m[INFO]\033[0m %s\n' "$*"
}

if ! command -v docker >/dev/null 2>&1; then
    echo "错误: 未检测到 docker 命令，请在部署 Chime 的 Linux 服务器上执行。" >&2
    exit 1
fi

inspect_val() {
    local container="$1"
    local fmt="$2"
    docker inspect -f "$fmt" "$container" 2>/dev/null || true
}

container_exists() {
    docker inspect "$1" >/dev/null 2>&1
}

echo "====================================================================="
echo "  Chime 容器隔离与安全边界核验"
echo "====================================================================="

# ---------------------------------------------------------------------
# 1. 核验常驻网关容器 (chime-gateway)
# ---------------------------------------------------------------------
echo ""
info "1. 检查常驻网关容器: ${GATEWAY_CONTAINER}"

if ! container_exists "${GATEWAY_CONTAINER}"; then
    fail "未找到容器 ${GATEWAY_CONTAINER}（如修改过容器名请传 --gateway <名称>）"
else
    gw_running="$(inspect_val "${GATEWAY_CONTAINER}" '{{.State.Running}}')"
    gw_image="$(inspect_val "${GATEWAY_CONTAINER}" '{{.Config.Image}}')"
    info "   运行状态=${gw_running}, 镜像=${gw_image}"

    gw_user="$(inspect_val "${GATEWAY_CONTAINER}" '{{.Config.User}}')"
    if [ -n "${gw_user}" ] && [ "${gw_user}" != "0" ] && [ "${gw_user}" != "0:0" ] && [ "${gw_user}" != "root" ]; then
        pass "网关以非 root 用户运行 (${gw_user})"
    else
        fail "网关未配置非 root 运行用户 (当前: '${gw_user:-root}')"
    fi

    gw_ro="$(inspect_val "${GATEWAY_CONTAINER}" '{{.HostConfig.ReadonlyRootfs}}')"
    if [ "${gw_ro}" = "true" ]; then
        pass "网关根文件系统为只读 (ReadonlyRootfs=true)"
    else
        fail "网关根文件系统非只读 (ReadonlyRootfs=${gw_ro})"
    fi

    gw_priv="$(inspect_val "${GATEWAY_CONTAINER}" '{{.HostConfig.Privileged}}')"
    if [ "${gw_priv}" = "false" ]; then
        pass "网关未开启特权模式 (Privileged=false)"
    else
        fail "网关开启了特权模式 (Privileged=${gw_priv})"
    fi

    gw_cap_drop="$(inspect_val "${GATEWAY_CONTAINER}" '{{range .HostConfig.CapDrop}}{{.}} {{end}}')"
    gw_cap_add="$(inspect_val "${GATEWAY_CONTAINER}" '{{range .HostConfig.CapAdd}}{{.}} {{end}}')"
    if printf '%s' " ${gw_cap_drop} " | grep -qiE ' (ALL|CAP_ALL) '; then
        pass "网关已移除全部默认 Linux Capabilities (CapDrop=${gw_cap_drop% })"
    else
        fail "网关未配置 cap_drop: ALL (当前: '${gw_cap_drop}')"
    fi
    if [ -z "${gw_cap_add// /}" ]; then
        pass "网关未额外追加任何高危 Capabilities (CapAdd 为空)"
    else
        fail "网关额外追加了 Capabilities: ${gw_cap_add}"
    fi

    gw_secopt="$(inspect_val "${GATEWAY_CONTAINER}" '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}')"
    if printf '%s' "${gw_secopt}" | grep -q 'no-new-privileges'; then
        pass "网关已启用 no-new-privileges"
    else
        fail "网关未启用 no-new-privileges (当前: '${gw_secopt}')"
    fi

    gw_netmode="$(inspect_val "${GATEWAY_CONTAINER}" '{{.HostConfig.NetworkMode}}')"
    gw_pidmode="$(inspect_val "${GATEWAY_CONTAINER}" '{{.HostConfig.PidMode}}')"
    if [ "${gw_netmode}" != "host" ]; then
        pass "网关未使用 host 网络模式 (NetworkMode=${gw_netmode})"
    else
        fail "网关使用了 host 网络模式"
    fi
    if [ -z "${gw_pidmode}" ]; then
        pass "网关未常驻共享其他容器 PID 命名空间 (PidMode 为空)"
    else
        fail "网关异常配置了共享 PID 命名空间 (PidMode=${gw_pidmode})"
    fi

    # 检查是否暴露了 0.0.0.0 或 :: 公网端口
    gw_ports="$(inspect_val "${GATEWAY_CONTAINER}" '{{range $p, $binds := .HostConfig.PortBindings}}{{range $binds}}{{$p}}->{{.HostIp}}:{{.HostPort}} {{end}}{{end}}')"
    if [ -z "${gw_ports// /}" ]; then
        pass "网关未映射任何宿主机端口（通过 Docker 内网供反代直通）"
    else
        bad_bind=0
        for item in ${gw_ports}; do
            host_part="${item#*->}"
            host_ip="${host_part%:*}"
            if [ -z "${host_ip}" ] || [ "${host_ip}" = "0.0.0.0" ] || [ "${host_ip}" = "::" ]; then
                bad_bind=1
            fi
        done
        if [ "${bad_bind}" -eq 0 ]; then
            pass "网关端口仅绑定本机回环地址 (${gw_ports% })"
        else
            fail "检测到网关暴露了非回环宿主机端口: ${gw_ports}"
        fi
    fi

    # 检查网络是否为纯离线 internal 网络（提示项）
    gw_nets="$(inspect_val "${GATEWAY_CONTAINER}" '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}')"
    all_internal=1
    net_summary=""
    for n in ${gw_nets}; do
        is_int="$(docker network inspect -f '{{.Internal}}' "$n" 2>/dev/null || echo false)"
        net_summary="${net_summary}${n}(internal=${is_int}) "
        if [ "${is_int}" != "true" ]; then
            all_internal=0
        fi
    done
    if [ -n "${gw_nets// /}" ] && [ "${all_internal}" -eq 1 ]; then
        pass "网关当前运行在纯离线 Docker 隔离网络中 (${net_summary% })"
    else
        info "   网关当前接入网络: ${net_summary:-无}（如需彻底禁用公网出站，可参考 tools/egress-lockdown/）"
    fi
fi

# ---------------------------------------------------------------------
# 2. 核验桌面运行容器 (chime-runtime)
# ---------------------------------------------------------------------
echo ""
info "2. 检查运行容器: ${RUNTIME_CONTAINER}"

if ! container_exists "${RUNTIME_CONTAINER}"; then
    warn "未找到运行容器 ${RUNTIME_CONTAINER}（如修改过容器名请传 --runtime <名称>）"
else
    rt_user="$(inspect_val "${RUNTIME_CONTAINER}" '{{.Config.User}}')"
    if [ -n "${rt_user}" ] && [ "${rt_user}" != "0" ] && [ "${rt_user}" != "0:0" ] && [ "${rt_user}" != "root" ]; then
        pass "运行容器以非 root 用户运行 (${rt_user})"
    else
        fail "运行容器未配置非 root 用户 (当前: '${rt_user:-root}')"
    fi

    rt_priv="$(inspect_val "${RUNTIME_CONTAINER}" '{{.HostConfig.Privileged}}')"
    rt_cap_drop="$(inspect_val "${RUNTIME_CONTAINER}" '{{range .HostConfig.CapDrop}}{{.}} {{end}}')"
    if [ "${rt_priv}" = "false" ] && printf '%s' " ${rt_cap_drop} " | grep -qiE ' (ALL|CAP_ALL) '; then
        pass "运行容器非特权且已移除全部 Capabilities"
    else
        fail "运行容器权限过宽 (Privileged=${rt_priv}, CapDrop='${rt_cap_drop}')"
    fi

    rt_ports="$(inspect_val "${RUNTIME_CONTAINER}" '{{range $p, $binds := .HostConfig.PortBindings}}{{range $binds}}{{$p}}->{{.HostIp}}:{{.HostPort}} {{end}}{{end}}')"
    if [ -z "${rt_ports// /}" ]; then
        pass "运行容器未映射任何宿主机端口"
    else
        fail "运行容器意外暴露了宿主机端口: ${rt_ports}"
    fi
fi

# ---------------------------------------------------------------------
# 3. 核验一次性初始化工具 (chime-init) 未常驻
# ---------------------------------------------------------------------
echo ""
info "3. 检查一次性初始化容器是否已退出清理"

init_running="$(docker ps --format '{{.Names}}' | grep -E '(^|[-_])chime-init($|[-_])' || true)"
if [ -z "${init_running}" ]; then
    pass "未检测到常驻运行的 chime-init 容器"
else
    fail "检测到仍在运行的初始化容器: ${init_running}（初始化完成后应自动退出并清理）"
fi

# ---------------------------------------------------------------------
# 4. 可选：核验本地部署目录文件权限与 compose 静态配置
# ---------------------------------------------------------------------
if [ -z "${DEPLOY_DIR}" ] && [ -f "./docker-compose.yml" ] && [ -f "./.env" ]; then
    DEPLOY_DIR="$(pwd)"
fi

if [ -n "${DEPLOY_DIR}" ]; then
    echo ""
    info "4. 检查部署目录权限与编排基线: ${DEPLOY_DIR}"

    if [ -f "${DEPLOY_DIR}/.env" ]; then
        env_perm="$(stat -c '%a' "${DEPLOY_DIR}/.env" 2>/dev/null || stat -f '%Lp' "${DEPLOY_DIR}/.env" 2>/dev/null || echo unknown)"
        if [ "${env_perm}" = "600" ] || [ "${env_perm}" = "400" ]; then
            pass ".env 文件权限严格 (${env_perm})"
        else
            warn ".env 文件权限为 ${env_perm}，建议执行 chmod 600 .env 收窄"
        fi
    else
        warn "部署目录中未找到 .env"
    fi

    for sub in "data/app" "data/runtime"; do
        if [ -d "${DEPLOY_DIR}/${sub}" ]; then
            dir_perm="$(stat -c '%a' "${DEPLOY_DIR}/${sub}" 2>/dev/null || stat -f '%Lp' "${DEPLOY_DIR}/${sub}" 2>/dev/null || echo unknown)"
            if [ "${dir_perm}" = "700" ]; then
                pass "${sub} 目录权限严格 (${dir_perm})"
            else
                warn "${sub} 目录权限为 ${dir_perm}，建议执行 chmod 700 ${sub}"
            fi
        fi
    done

    if [ -f "${DEPLOY_DIR}/docker-compose.yml" ]; then
        if grep -Eq '^[[:space:]]*network_mode:[[:space:]]*["'\'']?none["'\'']?' "${DEPLOY_DIR}/docker-compose.yml"; then
            pass "docker-compose.yml 中 chime-init 已配置 network_mode: none（离线运行）"
        else
            fail "docker-compose.yml 中未检测到 network_mode: none"
        fi
        if grep -Eq '0\.0\.0\.0:[0-9]+:6088' "${DEPLOY_DIR}/docker-compose.yml"; then
            fail "docker-compose.yml 中包含 0.0.0.0:6088 公网端口映射"
        else
            pass "docker-compose.yml 不含 0.0.0.0:6088 公网端口映射"
        fi
    fi
fi

echo ""
echo "====================================================================="
echo "  核验汇总: PASS=${PASS_COUNT}, WARN=${WARN_COUNT}, FAIL=${FAIL_COUNT}"
echo "====================================================================="

if [ "${FAIL_COUNT}" -gt 0 ]; then
    exit 1
fi
echo "ALL CHECKS PASSED"
