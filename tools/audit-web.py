#!/usr/bin/env python3
"""
Chime 公网只读安全基线与弱网体积自检工具（零第三方依赖，仅需 Python 3）

用途：
  在部署完成后，对你自己的 HTTPS 域名执行无侵入、只读验证：
  1. 首页可用性、响应耗时与 Brotli/Gzip 压缩检查
  2. 全站安全响应头检查（nosniff / SAMEORIGIN / no-referrer / CSP）
  3. 首页 HTML 零外部第三方 CDN 资源检查（所有脚本与样式均同源加载）
  4. /api/me 健康状态与加密/弱密码提醒状态检查
  5. 未认证大请求体拦截检查（防匿名内存耗尽）
  6. 路径穿越与敏感路径探测拦截检查
  7. 恶意 Origin 跨站 WebSocket 握手拦截检查（防 CSWSH）
  8. 首屏 JS + CSS 预压缩传输总体积检查

示例：
  python3 tools/audit-web.py --public-url https://chat.example.com
"""
import argparse
import base64
import gzip
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import zlib


def raw_http(base_url: str, method: str, path: str, headers=None, body: bytes = b"", timeout: float = 20.0):
    u = urllib.parse.urlsplit(base_url)
    is_https = u.scheme == "https"
    host = u.hostname
    port = u.port or (443 if is_https else 80)
    hdrs = dict(headers or {})
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))

    last_err = None
    for attempt in range(2):
        if is_https:
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            try:
                conn.request(method, path, body=body, headers=hdrs)
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                # 服务端认证前置拦截超大 Body 时会提前返回 401/413 并关闭写端，继续读取早退响应
                pass
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        except (TimeoutError, socket.timeout, http.client.HTTPException, OSError) as exc:
            last_err = exc
            if attempt == 0:
                time.sleep(0.8)
                continue
            raise
        finally:
            conn.close()
    raise last_err


def ws_handshake_status(base_url: str, path: str, origin: str) -> int:
    u = urllib.parse.urlsplit(base_url)
    is_https = u.scheme == "https"
    host = u.hostname
    port = u.port or (443 if is_https else 80)
    host_hdr = f"{host}:{port}" if u.port else host
    key = base64.b64encode(os.urandom(16)).decode()

    raw_sock = socket.create_connection((host, port), timeout=8)
    sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if is_https else raw_sock
    try:
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Origin: {origin}\r\n"
            f"\r\n"
        )
        sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        first_line = buf.split(b"\r\n", 1)[0].decode(errors="replace")
        parts = first_line.split(" ")
        return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    finally:
        sock.close()


def decode_http_body(body: bytes, hdrs: dict):
    enc = hdrs.get("content-encoding", "").strip().lower()
    if not enc or enc == "identity":
        return body, "identity", True
    if "gzip" in enc:
        try:
            return gzip.decompress(body), "gzip", True
        except Exception:
            return body, enc, False
    if "deflate" in enc:
        try:
            return zlib.decompress(body), "deflate", True
        except Exception:
            try:
                return zlib.decompress(body, -zlib.MAX_WBITS), "deflate", True
            except Exception:
                return body, enc, False
    return body, enc, False


def fetch_plain_html(base_url: str):
    """获取明文首页 HTML：优先请求 identity，若反代/CDN 强制压缩则回退 gzip 并使用标准库解压"""
    _, hdrs_id, raw_bytes = raw_http(base_url, "GET", "/", headers={"Accept-Encoding": "identity"})
    decoded, enc, ok = decode_http_body(raw_bytes, hdrs_id)
    if ok:
        return decoded.decode("utf-8", errors="ignore"), enc, True

    # 部分反代/CDN 可能忽略 identity 而直接返回 br，再显式请求 gzip 兜底解压
    _, hdrs_gz, gz_bytes = raw_http(base_url, "GET", "/", headers={"Accept-Encoding": "gzip, deflate"})
    decoded_gz, enc_gz, ok_gz = decode_http_body(gz_bytes, hdrs_gz)
    if ok_gz:
        return decoded_gz.decode("utf-8", errors="ignore"), enc_gz, True
    return "", enc_gz or enc, False


def record(results, name: str, ok: bool, detail: str):
    tag = "PASS" if ok else "FAIL"
    results.append((name, ok, detail))
    print(f"[{tag}] {name}: {detail}")


def run_audit(base_url: str, budget_kb: int):
    results = []
    print(f"=== Chime 公网只读安全基线与体积检查 ({base_url}) ===\n")

    # 1. 首页可用性与压缩
    t0 = time.time()
    st, hdrs, body = raw_http(base_url, "GET", "/", headers={"Accept-Encoding": "br, gzip"})
    ms = int((time.time() - t0) * 1000)
    record(
        results,
        "INDEX_REACHABLE",
        st == 200 and len(body) > 100,
        f"HTTP {st}, {len(body)} bytes, enc={hdrs.get('content-encoding')}, {ms}ms",
    )

    # 2. 全站安全响应头
    must_headers = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "sameorigin",
        "referrer-policy": "no-referrer",
    }
    missing = [k for k, v in must_headers.items() if v not in hdrs.get(k, "").lower()]
    has_csp = "default-src" in hdrs.get("content-security-policy", "").lower()
    record(
        results,
        "SECURITY_HEADERS",
        not missing and has_csp,
        f"missing={missing}, csp_present={has_csp}",
    )

    # 3. 首页零外部第三方 CDN 资源检查（兼容强制 gzip/deflate 的反代与 CDN）
    html, html_enc, html_ok = fetch_plain_html(base_url)
    if html_ok:
        ext_refs = re.findall(r'(?:src|href)=["\'](https?://[^"\']+|//[^"\']+)["\']', html, flags=re.IGNORECASE)
        record(
            results,
            "ZERO_EXTERNAL_CDN_IN_INDEX",
            len(ext_refs) == 0,
            f"首页无外部第三方脚本/样式/字体链接 (decoded={html_enc})"
            if not ext_refs
            else f"发现外部链接: {ext_refs[:5]}",
        )
    else:
        record(
            results,
            "ZERO_EXTERNAL_CDN_IN_INDEX",
            False,
            f"反代强制返回不支持自动解压的编码 ({html_enc})，无法解析首页 HTML",
        )

    # 4. /api/me 健康与安全状态
    st_me, _, body_me = raw_http(base_url, "GET", "/api/me")
    me_json = {}
    me_ok = False
    try:
        me_json = json.loads(body_me.decode("utf-8"))
        me_ok = st_me == 200 and "authed" in me_json and "totp_enabled" in me_json
    except Exception:
        pass
    record(
        results,
        "API_ME_HEALTH",
        me_ok,
        f"HTTP {st_me}, e2e_enabled={me_json.get('e2e_enabled')}, e2e_mode={me_json.get('e2e_mode')}, totp_enabled={me_json.get('totp_enabled')}, weak_pw={me_json.get('weak_password_warning')}",
    )

    # 5. 未认证大请求体拦截
    big_json = b'{"chat":"demo","text":"' + (b"A" * 90000) + b'"}'
    st_send, _, _ = raw_http(base_url, "POST", "/api/send", headers={"Content-Type": "application/json"}, body=big_json)
    st_up, _, _ = raw_http(
        base_url,
        "POST",
        "/api/send_file",
        headers={"Content-Type": "multipart/form-data; boundary=----chime"},
        body=b"X" * 200000,
    )
    record(
        results,
        "UNAUTH_LARGE_BODY_BLOCKED",
        st_send in (401, 413, 426) and st_up in (401, 413, 426),
        f"/api/send(90KB)->{st_send}, /api/send_file(200KB)->{st_up}",
    )

    # 6. 路径穿越与敏感路径拦截
    st_t1, _, _ = raw_http(base_url, "GET", "/api/..%2fetc/passwd")
    st_t2, _, _ = raw_http(base_url, "GET", "/desk/..%2fetc/passwd")
    record(
        results,
        "PATH_TRAVERSAL_BLOCKED",
        st_t1 in (400, 403, 404) and st_t2 in (400, 403, 404),
        f"/api/..->{st_t1}, /desk/..->{st_t2}",
    )

    # 7. 跨站 WebSocket 握手拦截（防 CSWSH）
    st_ws = ws_handshake_status(base_url, "/api/ws", "https://evil.example")
    st_vnc = ws_handshake_status(base_url, "/api/vnc/ws", "https://evil.example")
    record(
        results,
        "CSWSH_EVIL_ORIGIN_BLOCKED",
        st_ws in (401, 403) and st_vnc in (401, 403),
        f"/api/ws(evil)->{st_ws}, /api/vnc/ws(evil)->{st_vnc}",
    )

    # 8. 首屏 JS + CSS Brotli 体积检查
    assets = re.findall(r'(?:src|href)="(/assets/[^"]+\.(?:js|css))"', html)
    total_bytes = 0
    parts = []
    for asset in assets:
        st_a, h_a, b_a = raw_http(base_url, "GET", asset, headers={"Accept-Encoding": "br"})
        if st_a == 200:
            total_bytes += len(b_a)
            parts.append(f"{os.path.basename(asset)}={len(b_a) / 1024:.2f}KB({h_a.get('content-encoding')})")
    record(
        results,
        "FIRST_SCREEN_BROTLI_BUDGET",
        len(assets) >= 1 and total_bytes <= budget_kb * 1024,
        f"total={total_bytes / 1024:.2f}KB <= {budget_kb}KB [{', '.join(parts)}]",
    )

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print(f"\n================ 检查汇总: {passed}/{total} PASSED ================")
    return 0 if passed == total else 1


def main():
    parser = argparse.ArgumentParser(description="Chime 公网只读安全基线与体积检查工具")
    parser.add_argument("--public-url", required=True, help="你的 Chime HTTPS 访问地址，例如 https://chat.example.com")
    parser.add_argument("--budget-kb", type=int, default=70, help="首屏 JS+CSS Brotli 体积上限（KB，默认 70）")
    args = parser.parse_args()

    url = args.public_url.strip().rstrip("/")
    if not url.startswith(("https://", "http://")):
        print("错误: --public-url 必须包含协议头（推荐 https://）", file=sys.stderr)
        sys.exit(2)

    sys.exit(run_audit(url, args.budget_kb))


if __name__ == "__main__":
    main()
