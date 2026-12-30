use crate::model::NetCheckResult;
use crate::validate::{extract_host_without_port, is_valid_public_domain};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};
use tokio::time::timeout;

async fn check_tcp(addr: SocketAddr) -> bool {
    matches!(
        timeout(Duration::from_secs(3), TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

pub async fn check_domain_reachability(raw_url_or_domain: &str) -> NetCheckResult {
    let domain = extract_host_without_port(raw_url_or_domain);
    let mut notes = Vec::new();
    let mut resolved_ips = Vec::new();
    let mut port_80_open = false;
    let mut port_443_open = false;

    if domain.is_empty() {
        notes.push("请先输入有效的域名或地址".to_string());
        return NetCheckResult {
            domain,
            resolved_ips,
            port_80_open,
            port_443_open,
            notes,
        };
    }

    if !is_valid_public_domain(&domain) {
        notes.push("当前地址不是标准公网域名（如果是局域网 IP 或 localhost，无需做公网 DNS/80/443 检测）".to_string());
        return NetCheckResult {
            domain,
            resolved_ips,
            port_80_open,
            port_443_open,
            notes,
        };
    }

    match timeout(Duration::from_secs(4), lookup_host((domain.as_str(), 443))).await {
        Ok(Ok(addrs)) => {
            let mut seen = Vec::new();
            for sa in addrs {
                let ip = sa.ip().to_string();
                if !seen.contains(&ip) {
                    seen.push(ip);
                }
            }
            resolved_ips = seen;
            if resolved_ips.is_empty() {
                notes.push("暂未解析到公网 IP，请检查域名 DNS A 记录是否已保存生效".to_string());
            } else if let Some(first_ip) = resolved_ips.first() {
                if let Ok(ip_parsed) = first_ip.parse() {
                    let (p80, p443) = tokio::join!(
                        check_tcp(SocketAddr::new(ip_parsed, 80)),
                        check_tcp(SocketAddr::new(ip_parsed, 443)),
                    );
                    port_80_open = p80;
                    port_443_open = p443;
                    if !p80 && !p443 {
                        notes.push("域名已解析，但 80/443 端口当前不可达（若尚未启动 Chime 或 Caddy，属正常现象；请确保云安全组已放行 TCP 80 和 443）".to_string());
                    }
                }
            }
        }
        Ok(Err(e)) => {
            notes.push(format!("DNS 解析未就绪：{e}"));
        }
        Err(_) => {
            notes.push("DNS 解析超时，请检查本机网络或稍后重试".to_string());
        }
    }

    NetCheckResult {
        domain,
        resolved_ips,
        port_80_open,
        port_443_open,
        notes,
    }
}
