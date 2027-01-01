use crate::model::{BundleInspection, BundleKind, DebInspection};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use tar::Archive;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum InspectError {
    #[error("读取文件失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    InvalidFormat(String),
}

pub fn sha256_file(path: &Path) -> Result<(String, u64), InspectError> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), size))
}

fn infer_arch_from_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("arm64") || lower.contains("aarch64") {
        "arm64".to_string()
    } else if lower.contains("amd64") || lower.contains("x86_64") || lower.contains("x64") {
        "amd64".to_string()
    } else {
        "unknown".to_string()
    }
}

fn infer_version_from_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some((_, ver)) = trimmed.split_once(':') {
        let v = ver.trim();
        if v.split('.').count() == 3 && v.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
            return Some(v.to_string());
        }
    }
    None
}

fn parse_sidecar_sha256(sidecar_path: &Path, expected_hash: &str) -> Option<bool> {
    let content = std::fs::read_to_string(sidecar_path).ok()?;
    let first_token = content.split_whitespace().next()?.trim().to_ascii_lowercase();
    if first_token.len() == 64 && first_token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(first_token == expected_hash.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn inspect_bundle(path: &Path) -> Result<BundleInspection, InspectError> {
    if !path.is_file() {
        return Err(InspectError::InvalidFormat("部署包文件不存在".into()));
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("bundle.tar.gz")
        .to_string();
    if !file_name.to_ascii_lowercase().ends_with(".tar.gz") {
        return Err(InspectError::InvalidFormat("部署包必须是 .tar.gz 压缩包".into()));
    }

    let (sha256, size_bytes) = sha256_file(path)?;

    let sidecar = Path::new(&format!("{}.sha256", path.display())).to_path_buf();
    let (sidecar_sha256_path, sidecar_sha256_matched) = if sidecar.is_file() {
        (
            Some(sidecar.display().to_string()),
            parse_sidecar_sha256(&sidecar, &sha256),
        )
    } else {
        (None, None)
    };

    let file = File::open(path)?;
    let gz = GzDecoder::new(BufReader::new(file));
    let mut archive = Archive::new(gz);

    let mut is_upgrade = false;
    let mut has_install_sh = false;
    let mut has_caddy = false;
    let mut has_mac_compose = false;
    let mut version = String::new();
    let mut arch = infer_arch_from_name(&file_name);

    let entries = archive.entries()?;
    for entry_res in entries {
        let entry = entry_res?;
        let entry_path = entry.path()?.to_string_lossy().replace('\\', "/");
        let base = entry_path.rsplit('/').next().unwrap_or("");

        if base == "UPGRADE_MODE.txt" {
            is_upgrade = true;
        } else if base == "install.sh" {
            has_install_sh = true;
            if arch == "unknown" {
                let mut text = String::new();
                let _ = entry.take(8192).read_to_string(&mut text);
                if text.contains("linux/arm64") {
                    arch = "arm64".to_string();
                } else if text.contains("linux/amd64") {
                    arch = "amd64".to_string();
                }
            }
        } else if base == "caddy-image.txt" || base == "chime-caddy.tar" {
            has_caddy = true;
        } else if base == "docker-compose.mac.yml" {
            has_mac_compose = true;
        } else if base == "gateway-image.txt" {
            let mut text = String::new();
            let _ = entry.take(256).read_to_string(&mut text);
            if let Some(v) = infer_version_from_text(&text) {
                version = v;
            }
        }

        // 只扫元数据与清单，跳过大镜像 tar 以保证毫秒级响应
        if is_upgrade && !version.is_empty() {
            break;
        }
        if has_install_sh && has_caddy && !version.is_empty() && arch != "unknown" {
            break;
        }
    }

    if version.is_empty() {
        for part in file_name.split('-') {
            if part.split('.').count() == 3 && part.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
                version = part.to_string();
                break;
            }
        }
    }

    if !is_upgrade && !has_install_sh {
        return Err(InspectError::InvalidFormat("未在压缩包内找到 Chime 部署清单（install.sh 或 UPGRADE_MODE.txt）".into()));
    }

    let kind = if is_upgrade {
        BundleKind::Upgrade
    } else {
        BundleKind::Full
    };

    Ok(BundleInspection {
        path: path.display().to_string(),
        file_name,
        size_bytes,
        sha256,
        sidecar_sha256_path,
        sidecar_sha256_matched,
        kind,
        version: if version.is_empty() { "unknown".into() } else { version },
        arch,
        has_caddy,
        has_mac_compose,
    })
}

fn parse_deb_control_fields(control_text: &str) -> (Option<String>, Option<String>, Option<String>) {
    let mut pkg = None;
    let mut ver = None;
    let mut arch = None;
    for line in control_text.lines() {
        if let Some(v) = line.strip_prefix("Package:") {
            pkg = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Version:") {
            ver = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Architecture:") {
            arch = Some(v.trim().to_string());
        }
    }
    (pkg, ver, arch)
}

pub fn inspect_deb(path: &Path) -> Result<DebInspection, InspectError> {
    if !path.is_file() {
        return Err(InspectError::InvalidFormat("客户端安装包文件不存在".into()));
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("client.deb")
        .to_string();
    if !file_name.to_ascii_lowercase().ends_with(".deb") {
        return Err(InspectError::InvalidFormat("客户端安装包必须是 .deb 格式".into()));
    }

    let (sha256, size_bytes) = sha256_file(path)?;

    let mut file = File::open(path)?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    if &magic != b"!<arch>\n" {
        return Err(InspectError::InvalidFormat("不是有效的 Debian .deb 安装包（ar 头校验失败）".into()));
    }

    let mut package_name = None;
    let mut version = None;
    let mut arch_opt = None;
    let mut verified_remotely_required = false;

    loop {
        let mut hdr = [0u8; 60];
        if file.read_exact(&mut hdr).is_err() {
            break;
        }
        let name = std::str::from_utf8(&hdr[0..16]).unwrap_or("").trim().trim_end_matches('/');
        let size_str = std::str::from_utf8(&hdr[48..58]).unwrap_or("0").trim();
        let member_size: u64 = size_str
            .parse()
            .map_err(|_| InspectError::InvalidFormat("损坏的 .deb 成员头".into()))?;

        if name == "control.tar.gz" && member_size <= 8 * 1024 * 1024 {
            let mut buf = vec![0u8; member_size as usize];
            file.read_exact(&mut buf)?;
            let gz = GzDecoder::new(&buf[..]);
            let mut tar = Archive::new(gz);
            if let Ok(entries) = tar.entries() {
                for entry_res in entries {
                    if let Ok(entry) = entry_res {
                        let ep = entry.path().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                        if ep.ends_with("control") {
                            let mut text = String::new();
                            if entry.take(65536).read_to_string(&mut text).is_ok() {
                                let (p, v, a) = parse_deb_control_fields(&text);
                                package_name = p;
                                version = v;
                                arch_opt = a;
                                break;
                            }
                        }
                    }
                }
            }
            break;
        } else if name.starts_with("control.tar.") {
            verified_remotely_required = true;
            break;
        } else {
            let skip = member_size + (member_size % 2);
            let mut sink = std::io::sink();
            std::io::copy(&mut (&mut file).take(skip), &mut sink)?;
        }
    }

    let arch = arch_opt.unwrap_or_else(|| {
        verified_remotely_required = true;
        infer_arch_from_name(&file_name)
    });

    Ok(DebInspection {
        path: path.display().to_string(),
        file_name,
        size_bytes,
        sha256,
        package_name,
        version,
        arch,
        verified_remotely_required,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn test_inspect_full_bundle_tar_gz() {
        let dir = std::env::temp_dir().join(format!("chime_insp_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let tar_path = dir.join("Chime-2.7.0-linux-amd64.tar.gz");

        {
            let file = File::create(&tar_path).unwrap();
            let enc = GzEncoder::new(file, Compression::default());
            let mut builder = tar::Builder::new(enc);

            let gw_txt = b"chime-gateway:2.7.0\n";
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(gw_txt.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder.append_data(&mut h1, "Chime-2.7.0/gateway-image.txt", &gw_txt[..]).unwrap();

            let inst = b"#!/usr/bin/env bash\nlinux/amd64\n";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(inst.len() as u64);
            h2.set_mode(0o755);
            h2.set_cksum();
            builder.append_data(&mut h2, "Chime-2.7.0/install.sh", &inst[..]).unwrap();

            let cad = b"caddy:2.10.2-alpine\n";
            let mut h3 = tar::Header::new_gnu();
            h3.set_size(cad.len() as u64);
            h3.set_mode(0o644);
            h3.set_cksum();
            builder.append_data(&mut h3, "Chime-2.7.0/caddy-image.txt", &cad[..]).unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }

        let info = inspect_bundle(&tar_path).unwrap();
        assert_eq!(info.kind, BundleKind::Full);
        assert_eq!(info.version, "2.7.0");
        assert_eq!(info.arch, "amd64");
        assert!(info.has_caddy);

        let sidecar = dir.join("Chime-2.7.0-linux-amd64.tar.gz.sha256");
        std::fs::write(&sidecar, format!("{}  Chime-2.7.0-linux-amd64.tar.gz\n", info.sha256)).unwrap();
        let info2 = inspect_bundle(&tar_path).unwrap();
        assert_eq!(info2.sidecar_sha256_matched, Some(true));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_inspect_deb_control_gz() {
        let dir = std::env::temp_dir().join(format!("chime_deb_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let deb_path = dir.join("demo_4.1.0_arm64.deb");

        let mut control_gz = Vec::new();
        {
            let enc = GzEncoder::new(&mut control_gz, Compression::default());
            let mut builder = tar::Builder::new(enc);
            let ctrl = b"Package: demo-client\nVersion: 4.1.0\nArchitecture: arm64\n";
            let mut h = tar::Header::new_gnu();
            h.set_size(ctrl.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            builder.append_data(&mut h, "./control", &ctrl[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        {
            let mut f = File::create(&deb_path).unwrap();
            f.write_all(b"!<arch>\n").unwrap();
            let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "control.tar.gz/", "0", "0", "0", "100644", control_gz.len());
            assert_eq!(header.len(), 60);
            f.write_all(header.as_bytes()).unwrap();
            f.write_all(&control_gz).unwrap();
            if control_gz.len() % 2 == 1 {
                f.write_all(b"\n").unwrap();
            }
        }

        let info = inspect_deb(&deb_path).unwrap();
        assert_eq!(info.arch, "arm64");
        assert_eq!(info.version.as_deref(), Some("4.1.0"));
        assert_eq!(info.package_name.as_deref(), Some("demo-client"));
        assert!(!info.verified_remotely_required);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
