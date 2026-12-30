use crate::model::{BundleInspection, DebInspection, DeployConfig, ProxyMode};
use std::net::Ipv4Addr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
}

pub fn shell_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn env_quote_single(raw: &str) -> String {
    shell_quote(raw)
}

pub fn validate_install_dir(dir: &str) -> Result<String, ValidationError> {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::Invalid("安装目录不能为空".into()));
    }
    if !trimmed.starts_with('/') {
        return Err(ValidationError::Invalid("远程安装目录必须是绝对路径（以 / 开头）".into()));
    }
    if trimmed.contains("..") || trimmed.contains('\0') {
        return Err(ValidationError::Invalid("安装目录不能包含 .. 或空字节".into()));
    }
    let bad_chars = ['$', '`', '"', '\'', '\\', ';', '|', '&', '<', '>', '\n', '\r', ' '];
    if trimmed.chars().any(|c| bad_chars.contains(&c)) {
        return Err(ValidationError::Invalid("安装目录不能包含空格或特殊控制字符".into()));
    }
    let normalized = trimmed.trim_end_matches('/');
    if normalized.is_empty() {
        return Err(ValidationError::Invalid("安装目录不能是根目录 /".into()));
    }
    Ok(normalized.to_string())
}

pub fn validate_docker_name(name: &str) -> Result<(), ValidationError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ValidationError::Invalid("Docker 名称长度必须为 1–64 个字符".into()));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ValidationError::Invalid("Docker 名称必须以字母或数字开头".into()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
    {
        return Err(ValidationError::Invalid("Docker 名称仅允许字母、数字、点、下划线和短横线".into()));
    }
    Ok(())
}

pub fn is_valid_public_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    if d.len() < 3 || d.len() > 253 {
        return false;
    }
    if d == "localhost"
        || d.ends_with(".localhost")
        || d == "example.com"
        || d.ends_with(".example.com")
        || d.ends_with(".local")
    {
        return false;
    }
    if d.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        let b = label.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

pub fn is_private_ipv4(raw: &str) -> bool {
    let Ok(ip) = raw.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, c, d] = ip.octets();
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 127 && b == 0 && c == 0 && d == 1)
}

pub fn normalize_public_url(raw: &str) -> Result<String, ValidationError> {
    let mut trimmed = raw.trim().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        return Err(ValidationError::Invalid("访问地址不能为空".into()));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ValidationError::Invalid("访问地址不能包含空白或控制字符".into()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        trimmed = format!("https://{trimmed}");
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(ValidationError::Invalid("访问地址格式无效".into()));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ValidationError::Invalid("访问地址仅支持 http:// 或 https://".into()));
    }
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_ascii_lowercase(), format!("/{}", p)),
        None => (rest.to_ascii_lowercase(), String::new()),
    };
    if host.is_empty() || host == "chat.example.com" || host == "example.com" {
        return Err(ValidationError::Invalid("请填写你自己的真实域名或内网 IP，不要使用示例地址".into()));
    }
    Ok(format!("{scheme}://{host}{path}"))
}

pub fn extract_host_without_port(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    authority.split(':').next().unwrap_or("").to_ascii_lowercase()
}

pub fn validate_password(password: &str) -> Result<(), ValidationError> {
    if password.chars().count() < 12 {
        return Err(ValidationError::Invalid("网页登录密码至少需要 12 个字符".into()));
    }
    if password.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(ValidationError::Invalid("登录密码不能包含换行或空字符".into()));
    }
    Ok(())
}

pub fn normalize_arch(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "x86_64" | "amd64" | "x64" => "amd64".to_string(),
        "aarch64" | "arm64" => "arm64".to_string(),
        _ => s,
    }
}

pub fn validate_arch_match(
    target_arch: &str,
    bundle: &BundleInspection,
    deb: &DebInspection,
) -> Result<(), ValidationError> {
    let t = normalize_arch(target_arch);
    let b = normalize_arch(&bundle.arch);
    let d = normalize_arch(&deb.arch);

    if t != "amd64" && t != "arm64" {
        return Err(ValidationError::Invalid(format!(
            "目标系统架构不受支持：{target_arch}"
        )));
    }
    if b != "unknown" && b != t {
        return Err(ValidationError::Invalid(format!(
            "离线部署包架构（{}）与目标机器架构（{}）不匹配",
            bundle.arch, target_arch
        )));
    }
    if d != "unknown" && d != "all" && d != t {
        return Err(ValidationError::Invalid(format!(
            "客户端 .deb 安装包架构（{}）与目标机器架构（{}）不匹配",
            deb.arch, target_arch
        )));
    }
    Ok(())
}

pub fn validate_deploy_config(config: &DeployConfig) -> Result<String, ValidationError> {
    validate_password(&config.web_password)?;
    let normalized_url = normalize_public_url(&config.public_url)?;
    if config.bind_port < 1024 {
        return Err(ValidationError::Invalid("监听端口必须在 1024–65535 之间".into()));
    }
    match config.proxy_mode {
        ProxyMode::AutoCaddy => {
            if !normalized_url.starts_with("https://") {
                return Err(ValidationError::Invalid("自动 HTTPS 模式要求访问地址以 https:// 开头".into()));
            }
            let rest = normalized_url.trim_start_matches("https://");
            if rest.contains('/') {
                return Err(ValidationError::Invalid("自动 HTTPS 模式不支持带子路径的域名".into()));
            }
            let domain = extract_host_without_port(&normalized_url);
            if !is_valid_public_domain(&domain) {
                return Err(ValidationError::Invalid(format!(
                    "自动 HTTPS 需要真实公网域名，当前为：{domain}"
                )));
            }
            Ok(format!("https://{domain}"))
        }
        ProxyMode::LanDirect => {
            if !is_private_ipv4(&config.lan_bind_ip) || config.lan_bind_ip.trim() == "127.0.0.1" {
                return Err(ValidationError::Invalid("局域网直连模式必须指定有效的内网 IPv4（不能是 127.0.0.1 或公网 IP）".into()));
            }
            Ok(normalized_url)
        }
        ProxyMode::DockerProxyNet => {
            validate_docker_name(&config.proxy_network)?;
            Ok(normalized_url)
        }
        ProxyMode::LocalReverseProxy => Ok(normalized_url),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::BundleKind;

    #[test]
    fn test_shell_and_env_quoting() {
        assert_eq!(shell_quote("abc$123'xyz"), "'abc$123'\"'\"'xyz'");
        assert_eq!(env_quote_single("P@ss$w0rd!"), "'P@ss$w0rd!'");
    }

    #[test]
    fn test_domain_and_private_ip_rules() {
        assert!(is_valid_public_domain("chat.example.org"));
        assert!(is_valid_public_domain("mychime.duckdns.org"));
        assert!(!is_valid_public_domain("192.168.1.10"));
        assert!(!is_valid_public_domain("localhost"));
        assert!(!is_valid_public_domain("chat.example.com"));

        assert!(is_private_ipv4("192.168.1.50"));
        assert!(is_private_ipv4("10.0.0.2"));
        assert!(is_private_ipv4("172.18.0.5"));
        assert!(is_private_ipv4("100.64.1.2"));
        assert!(!is_private_ipv4("8.8.8.8"));
        assert!(!is_private_ipv4("0.0.0.0"));
    }

    #[test]
    fn test_install_dir_rejects_traversal() {
        assert!(validate_install_dir("/opt/chime/").is_ok());
        assert!(validate_install_dir("/opt/../etc").is_err());
        assert!(validate_install_dir("relative/path").is_err());
        assert!(validate_install_dir("/opt/chime;rm -rf /").is_err());
    }

    #[test]
    fn test_arch_cross_validation() {
        let bundle = BundleInspection {
            path: "a.tar.gz".into(),
            file_name: "Chime-2.7.0-linux-arm64.tar.gz".into(),
            size_bytes: 100,
            sha256: "0".repeat(64),
            sidecar_sha256_path: None,
            sidecar_sha256_matched: None,
            kind: BundleKind::Full,
            version: "2.7.0".into(),
            arch: "arm64".into(),
            has_caddy: true,
            has_mac_compose: true,
        };
        let deb_ok = DebInspection {
            path: "c.deb".into(),
            file_name: "client_arm64.deb".into(),
            size_bytes: 10,
            sha256: "1".repeat(64),
            package_name: Some("client".into()),
            version: Some("4.1.0".into()),
            arch: "arm64".into(),
            verified_remotely_required: false,
        };
        let deb_bad = DebInspection {
            arch: "amd64".into(),
            ..deb_ok.clone()
        };

        assert!(validate_arch_match("aarch64", &bundle, &deb_ok).is_ok());
        assert!(validate_arch_match("x86_64", &bundle, &deb_ok).is_err());
        assert!(validate_arch_match("aarch64", &bundle, &deb_bad).is_err());
    }
}
