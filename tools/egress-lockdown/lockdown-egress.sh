#!/usr/bin/env bash
# =====================================================================
# Chime 网关出站防火墙管理脚本（基于宿主机 iptables / ip6tables DOCKER-USER 链）
#
# 特点：
#   - 仅针对 chime-gateway 容器的源 IP 生效，不影响 chime-runtime 及宿主机其他容器；
#   - 若容器分配了 IPv6 地址且宿主机启用 ip6tables DOCKER-USER 链，会自动同步锁定 IPv6 出站；
#   - 使用独立子链 CHIME-GW-EGRESS，支持一键 status 查看拦截计数与一键 reset 完整回滚；
#   - 支持两种模式：
#       offline   : 拦截网关发起的全部公网出站连接（保留反代回包与本地私网通信）
#       allowlist : 仅放行指定推送域名/IP 的 443 出口（可配 DNS 53），其余公网出站全部拦截
#
# 用法示例：
#   sudo bash lockdown-egress.sh apply --mode offline
#   sudo bash lockdown-egress.sh apply --mode allowlist --allow push.example.com
#   sudo bash lockdown-egress.sh status
#   sudo bash lockdown-egress.sh reset
# =====================================================================
set -euo pipefail

CHAIN="CHIME-GW-EGRESS"
CONTAINER="chime-gateway"
MODE="offline"
ALLOW_DNS="auto"
ALLOW_TARGETS=()

usage() {
    cat <<'EOF'
用法: sudo bash lockdown-egress.sh <子命令> [选项]

子命令:
  apply     下发或刷新出站隔离规则
  status    查看当前隔离规则与拦截数据包计数
  reset     清空本脚本创建的规则并恢复默认网络

选项:
  --container <名称>     目标网关容器名（默认: chime-gateway）
  --mode <offline|allowlist>
                         offline=封锁全部公网出站；allowlist=仅放行白名单目标（默认: offline）
  --allow <域名|IP|CIDR> 白名单目标，可重复传入多次（仅 allowlist 模式有效）
  --allow-dns            allowlist 模式下显式放行 UDP/TCP 53 端口（传入域名时自动开启）
  -h, --help             显示本帮助
EOF
}

if [ $# -lt 1 ]; then
    usage >&2
    exit 2
fi

ACTION="$1"
shift

while [ $# -gt 0 ]; do
    case "$1" in
        --container)
            CONTAINER="${2:-}"
            shift 2
            ;;
        --mode)
            MODE="${2:-}"
            shift 2
            ;;
        --allow)
            ALLOW_TARGETS+=("${2:-}")
            shift 2
            ;;
        --allow-dns)
            ALLOW_DNS="yes"
            shift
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

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "错误: 管理 iptables 规则需要 root 权限，请使用 sudo 运行。" >&2
    exit 1
fi

for cmd in iptables docker; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "错误: 未检测到命令 ${cmd}" >&2
        exit 1
    fi
done

ensure_docker_user_chain() {
    if ! iptables -L DOCKER-USER -n >/dev/null 2>&1; then
        echo "错误: 未检测到 iptables DOCKER-USER 链，请确认 Docker 服务已运行。" >&2
        exit 1
    fi
}

has_ip6tables_docker_user() {
    command -v ip6tables >/dev/null 2>&1 && ip6tables -L DOCKER-USER -n >/dev/null 2>&1
}

cleanup_rules() {
    # 移除 DOCKER-USER 中所有指向 CHIME-GW-EGRESS 的跳转规则
    while IFS= read -r rule_num; do
        [ -n "${rule_num}" ] && iptables -D DOCKER-USER "${rule_num}"
    done < <(iptables -L DOCKER-USER --line-numbers -n | awk -v ch="${CHAIN}" '$2 == ch {print $1}' | sort -rn)

    if iptables -L "${CHAIN}" -n >/dev/null 2>&1; then
        iptables -F "${CHAIN}"
        iptables -X "${CHAIN}"
    fi
}

cleanup_rules_v6() {
    if ! has_ip6tables_docker_user; then
        return 0
    fi
    while IFS= read -r rule_num; do
        [ -n "${rule_num}" ] && ip6tables -D DOCKER-USER "${rule_num}"
    done < <(ip6tables -L DOCKER-USER --line-numbers -n | awk -v ch="${CHAIN}" '$2 == ch {print $1}' | sort -rn)

    if ip6tables -L "${CHAIN}" -n >/dev/null 2>&1; then
        ip6tables -F "${CHAIN}"
        ip6tables -X "${CHAIN}"
    fi
}

get_container_ipv4s() {
    docker inspect -f '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}}{{"\n"}}{{end}}{{end}}' "${CONTAINER}" 2>/dev/null | sed '/^$/d' | sort -u
}

get_container_ipv6s() {
    docker inspect -f '{{range .NetworkSettings.Networks}}{{if .GlobalIPv6Address}}{{.GlobalIPv6Address}}{{"\n"}}{{end}}{{end}}' "${CONTAINER}" 2>/dev/null | sed '/^$/d' | sort -u
}

is_ipv4_or_cidr() {
    printf '%s' "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'
}

is_ipv6_or_cidr() {
    printf '%s' "$1" | grep -Eq '^[0-9a-fA-F:]+(/[0-9]{1,3})?$' && printf '%s' "$1" | grep -q ':'
}

resolve_target_ipv4s() {
    local target="$1"
    if is_ipv4_or_cidr "${target}"; then
        printf '%s\n' "${target}"
        return 0
    fi
    if is_ipv6_or_cidr "${target}"; then
        return 0
    fi
    if command -v getent >/dev/null 2>&1; then
        (getent ahostsv4 "${target}" 2>/dev/null || true) | awk '{print $1}' | sort -u
    elif command -v dig >/dev/null 2>&1; then
        (dig +short A "${target}" 2>/dev/null || true) | grep -E '^[0-9]+\.' | sort -u || true
    else
        echo "错误: 无法解析域名 ${target}（缺少 getent/dig），请直接填写 IP 或 CIDR。" >&2
        return 1
    fi
}

resolve_target_ipv6s() {
    local target="$1"
    if is_ipv6_or_cidr "${target}"; then
        printf '%s\n' "${target}"
        return 0
    fi
    if is_ipv4_or_cidr "${target}"; then
        return 0
    fi
    if command -v getent >/dev/null 2>&1; then
        (getent ahostsv6 "${target}" 2>/dev/null || true) | awk '{print $1}' | sort -u
    elif command -v dig >/dev/null 2>&1; then
        (dig +short AAAA "${target}" 2>/dev/null || true) | grep -E '^[0-9a-fA-F:]+$' | sort -u || true
    else
        return 0
    fi
}

ensure_docker_user_chain

case "${ACTION}" in
    reset)
        cleanup_rules
        cleanup_rules_v6
        echo "[OK] 已清除 ${CHAIN} (IPv4/IPv6) 规则并恢复默认出站策略。"
        ;;

    status)
        echo "=== [IPv4] DOCKER-USER 跳转项 ==="
        iptables -L DOCKER-USER -nv --line-numbers | grep -E "num|target|${CHAIN}" || true
        echo ""
        if iptables -L "${CHAIN}" -n >/dev/null 2>&1; then
            echo "=== [IPv4] ${CHAIN} 规则与命中计数 ==="
            iptables -L "${CHAIN}" -nv --line-numbers
        else
            echo "[INFO] 当前未启用 IPv4 ${CHAIN} 出站隔离规则。"
        fi

        if has_ip6tables_docker_user && ip6tables -L "${CHAIN}" -n >/dev/null 2>&1; then
            echo ""
            echo "=== [IPv6] DOCKER-USER 跳转项 ==="
            ip6tables -L DOCKER-USER -nv --line-numbers | grep -E "num|target|${CHAIN}" || true
            echo ""
            echo "=== [IPv6] ${CHAIN} 规则与命中计数 ==="
            ip6tables -L "${CHAIN}" -nv --line-numbers
        else
            mapfile -t CUR_IP6S < <(get_container_ipv6s)
            if [ "${#CUR_IP6S[@]}" -gt 0 ]; then
                echo ""
                echo "[WARN] 检测到容器存在 IPv6 地址 (${CUR_IP6S[*]})，但当前未启用 IPv6 隔离规则。"
            fi
        fi
        ;;

    apply)
        if [ "${MODE}" != "offline" ] && [ "${MODE}" != "allowlist" ]; then
            echo "错误: --mode 仅支持 offline 或 allowlist" >&2
            exit 2
        fi
        if [ "${MODE}" = "allowlist" ] && [ "${#ALLOW_TARGETS[@]}" -eq 0 ]; then
            echo "错误: allowlist 模式至少需要传入一个 --allow <域名|IP|CIDR>" >&2
            exit 2
        fi

        mapfile -t GW_IPS < <(get_container_ipv4s)
        mapfile -t GW_IP6S < <(get_container_ipv6s)
        if [ "${#GW_IPS[@]}" -eq 0 ] && [ "${#GW_IP6S[@]}" -eq 0 ]; then
            echo "错误: 未能读取容器 ${CONTAINER} 的 IP 地址（容器可能未运行或处于 network_mode: none）。" >&2
            exit 1
        fi

        cleanup_rules
        cleanup_rules_v6

        if [ "${#GW_IPS[@]}" -gt 0 ]; then
            iptables -N "${CHAIN}"

            # 1. 放行已建立连接的回包（确保反代发来的 HTTP/WSS 请求正常响应）
            iptables -A "${CHAIN}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

            # 2. 放行常见内网段通信（如反代或自建内网推送服务），拦截全部公网主动外连
            for priv in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
                iptables -A "${CHAIN}" -d "${priv}" -j ACCEPT
            done

            # 3. allowlist 模式：仅放行明确允许的 HTTPS (443) 目标
            if [ "${MODE}" = "allowlist" ]; then
                has_domain=0
                for t in "${ALLOW_TARGETS[@]}"; do
                    if ! is_ipv4_or_cidr "$t" && ! is_ipv6_or_cidr "$t"; then
                        has_domain=1
                    fi
                    mapfile -t RESOLVED < <(resolve_target_ipv4s "$t")
                    if [ "${#RESOLVED[@]}" -eq 0 ]; then
                        if ! is_ipv6_or_cidr "$t"; then
                            echo "警告: 目标 ${t} 未解析到 IPv4 地址，已跳过 IPv4 规则。" >&2
                        fi
                        continue
                    fi
                    for ip in "${RESOLVED[@]}"; do
                        iptables -A "${CHAIN}" -p tcp -d "${ip}" --dport 443 -j ACCEPT
                        echo "[ALLOW][IPv4] ${t} -> ${ip}:443"
                    done
                done

                if [ "${ALLOW_DNS}" = "yes" ] || [ "${has_domain}" -eq 1 ]; then
                    iptables -A "${CHAIN}" -p udp --dport 53 -j ACCEPT
                    iptables -A "${CHAIN}" -p tcp --dport 53 -j ACCEPT
                    echo "[ALLOW][IPv4] DNS 查询 (53/udp, 53/tcp)"
                fi
            fi

            # 4. 其余所有发往公网的新建连接一律丢弃（方便用 status 观察 pkts 计数）
            iptables -A "${CHAIN}" -j DROP

            # 将容器的每个 IPv4 地址挂载到 DOCKER-USER 链最前面
            for gw_ip in "${GW_IPS[@]}"; do
                iptables -I DOCKER-USER 1 -s "${gw_ip}/32" -j "${CHAIN}"
                echo "[LOCK][IPv4] 已为 ${CONTAINER} (${gw_ip}) 启用 ${MODE} 出站隔离"
            done
        fi

        # 5. 若容器分配了 IPv6 地址，同步通过 ip6tables DOCKER-USER 链锁定 IPv6 出站
        if [ "${#GW_IP6S[@]}" -gt 0 ]; then
            if has_ip6tables_docker_user; then
                ip6tables -N "${CHAIN}"
                ip6tables -A "${CHAIN}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
                for priv6 in ::1/128 fc00::/7 fe80::/10; do
                    ip6tables -A "${CHAIN}" -d "${priv6}" -j ACCEPT
                done

                if [ "${MODE}" = "allowlist" ]; then
                    has_domain6=0
                    for t in "${ALLOW_TARGETS[@]}"; do
                        if ! is_ipv4_or_cidr "$t" && ! is_ipv6_or_cidr "$t"; then
                            has_domain6=1
                        fi
                        mapfile -t RESOLVED6 < <(resolve_target_ipv6s "$t")
                        for ip6 in "${RESOLVED6[@]}"; do
                            [ -z "${ip6}" ] && continue
                            ip6tables -A "${CHAIN}" -p tcp -d "${ip6}" --dport 443 -j ACCEPT
                            echo "[ALLOW][IPv6] ${t} -> [${ip6}]:443"
                        done
                    done

                    if [ "${ALLOW_DNS}" = "yes" ] || [ "${has_domain6}" -eq 1 ]; then
                        ip6tables -A "${CHAIN}" -p udp --dport 53 -j ACCEPT
                        ip6tables -A "${CHAIN}" -p tcp --dport 53 -j ACCEPT
                        echo "[ALLOW][IPv6] DNS 查询 (53/udp, 53/tcp)"
                    fi
                fi

                ip6tables -A "${CHAIN}" -j DROP
                for gw_ip6 in "${GW_IP6S[@]}"; do
                    ip6tables -I DOCKER-USER 1 -s "${gw_ip6}/128" -j "${CHAIN}"
                    echo "[LOCK][IPv6] 已为 ${CONTAINER} (${gw_ip6}) 启用 ${MODE} 出站隔离"
                done
            else
                echo "[WARN] 检测到容器 ${CONTAINER} 存在 IPv6 地址 (${GW_IP6S[*]})，但宿主机未检测到 ip6tables DOCKER-USER 链。" >&2
                echo "       为避免 IPv6 旁路出站，建议在 Docker 中关闭该网络 IPv6，或启用 ip6tables 支持后重试。" >&2
            fi
        fi

        echo ""
        echo "[OK] 规则已生效。可执行以下命令实时核验与查看拦截统计："
        echo "     sudo bash $(basename "$0") status"
        echo "     sudo bash $(dirname "$0")/watch-egress.sh --container ${CONTAINER}"
        echo "提示: 若重建容器导致 IP 变化，或 allowlist 中使用 CDN 的推送域名 IP 发生轮换，重新执行一次 apply 即可刷新。"
        ;;

    *)
        echo "未知子命令: ${ACTION}" >&2
        usage >&2
        exit 2
        ;;
esac
