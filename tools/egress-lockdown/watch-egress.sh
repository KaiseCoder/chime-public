#!/usr/bin/env bash
# =====================================================================
# Chime 网关实时外连观察脚本（只读，不改动任何防火墙或容器配置）
#
# 用途：
#   实时查看 chime-gateway 当前网络命名空间内的活跃 TCP/UDP 套接字，
#   或通过 tcpdump 抓包观察除 6088 入站外是否存在异常对外连接。
#
# 用法：
#   sudo bash watch-egress.sh
#   sudo bash watch-egress.sh --container chime-gateway --mode tcpdump
# =====================================================================
set -euo pipefail

CONTAINER="chime-gateway"
MODE="ss"
INTERVAL="2"

usage() {
    cat <<'EOF'
用法: sudo bash watch-egress.sh [选项]

选项:
  --container <名称>     网关容器名（默认: chime-gateway）
  --mode <ss|tcpdump>    ss=每 2 秒刷新容器内连接表（默认）；tcpdump=实时抓包过滤非 6088 流量
  --interval <秒>        ss 模式刷新间隔（默认: 2）
  -h, --help             显示本帮助
EOF
}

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
        --interval)
            INTERVAL="${2:-2}"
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

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "错误: 进入容器网络命名空间或抓包需要 root 权限，请使用 sudo 运行。" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "错误: 未检测到 docker 命令。" >&2
    exit 1
fi

PID="$(docker inspect -f '{{.State.Pid}}' "${CONTAINER}" 2>/dev/null || true)"
if [ -z "${PID}" ] || [ "${PID}" = "0" ]; then
    echo "错误: 容器 ${CONTAINER} 未运行或不存在。" >&2
    exit 1
fi

if ! command -v nsenter >/dev/null 2>&1; then
    echo "错误: 未检测到 nsenter 命令（通常属于 util-linux 包）。" >&2
    exit 1
fi

if [ "${MODE}" = "tcpdump" ]; then
    if ! command -v tcpdump >/dev/null 2>&1; then
        echo "错误: 未检测到 tcpdump，请先安装 tcpdump 或使用默认的 --mode ss。" >&2
        exit 1
    fi
    echo "====================================================================="
    echo "  正在监听 ${CONTAINER} (PID=${PID}) 的非 6088 端口流量（按 Ctrl+C 停止）"
    echo "  说明: 正常静默且未启用推送时，下方应无任何对外公网流量输出。"
    echo "====================================================================="
    exec nsenter -t "${PID}" -n tcpdump -n -l -i any "not port 6088"
fi

if ! command -v ss >/dev/null 2>&1; then
    echo "错误: 未检测到 ss 命令（iproute2），请尝试 --mode tcpdump。" >&2
    exit 1
fi

echo "====================================================================="
echo "  实时观察 ${CONTAINER} (PID=${PID}) 网络连接（每 ${INTERVAL}s 刷新，Ctrl+C 退出）"
echo "====================================================================="
while true; do
    printf '\n--- %s ---\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    nsenter -t "${PID}" -n ss -tunap || true
    sleep "${INTERVAL}"
done
