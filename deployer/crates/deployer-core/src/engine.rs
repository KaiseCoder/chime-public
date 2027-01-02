use crate::inspect::inspect_bundle;
use crate::local_transport::{
    deploy_local, local_doctor, poll_local_init_once, probe_local, uninstall_local, upgrade_local,
};
use crate::model::{
    BundleKind, DeployConfig, DeployResult, DeployTarget, DoctorReport, InitWatchStatus,
    ProbeReport, ProxyMode, TargetKind, UninstallOptions,
};
use crate::scripts::{
    build_remote_deploy_script, build_remote_doctor_script, build_remote_init_check_script,
    build_remote_probe_script, build_remote_uninstall_script, build_remote_upgrade_script,
    generate_cookie_secret_hex, parse_probe_output, render_caddyfile, render_env_file,
    render_override_yml,
};
use crate::ssh_transport::SshClient;
use crate::validate::{
    extract_host_without_port, validate_deploy_config, validate_install_dir,
};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

static INIT_POLL_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

struct PollGuard;

impl Drop for PollGuard {
    fn drop(&mut self) {
        INIT_POLL_IN_FLIGHT.store(false, Ordering::Release);
    }
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Ssh(String),
    #[error("{0}")]
    Local(String),
}

pub fn redact_sensitive_line(line: &str) -> String {
    const SENSITIVE_KEYS: [&str; 8] = [
        "WEB_PASSWORD=",
        "WEB_PASSWORD_HASH=",
        "WEB_COOKIE_SECRET=",
        "WEB_TOTP_SECRET=",
        "SERVERCHAN_SENDKEY=",
        "PUSHPLUS_TOKEN=",
        "BARK_URL=",
        "MEOW_URL=",
    ];
    for key in SENSITIVE_KEYS {
        if let Some(pos) = line.find(key) {
            let prefix = &line[..pos + key.len()];
            return format!("{prefix}<已脱敏>");
        }
    }
    line.to_string()
}

pub fn parse_stage_line(line: &str) -> Option<(String, u8, String)> {
    let rest = line.strip_prefix("@@CHIME_STAGE:")?;
    let mut parts = rest.splitn(3, ':');
    let stage = parts.next()?.to_string();
    let pct = parts.next()?.parse::<u8>().ok()?;
    let msg = parts.next()?.to_string();
    Some((stage, pct, msg))
}

fn unique_suffix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

pub async fn probe_target(target: &DeployTarget) -> Result<ProbeReport, EngineError> {
    match target.kind {
        TargetKind::LocalDocker => probe_local(&target.install_dir)
            .await
            .map_err(|e| EngineError::Local(e.to_string())),
        TargetKind::RemoteSsh => {
            let ssh_cfg = target
                .ssh
                .as_ref()
                .ok_or_else(|| EngineError::Validation("请填写 SSH 连接信息".into()))?;
            let install_dir = validate_install_dir(&target.install_dir)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let client = SshClient::connect(ssh_cfg)
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;
            let script = build_remote_probe_script(&install_dir);
            let (code, stdout, stderr) = client
                .exec_capture(&format!("bash -s <<'__CHIME_PROBE__'\n{script}\n__CHIME_PROBE__"))
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;
            if code != 0 && stdout.trim().is_empty() {
                return Err(EngineError::Ssh(format!("环境体检失败：{stderr}")));
            }
            Ok(parse_probe_output(&stdout, client.fingerprint))
        }
    }
}

pub async fn run_deploy<P, L>(
    config: &DeployConfig,
    mut on_progress: P,
    mut on_log: L,
) -> Result<DeployResult, EngineError>
where
    P: FnMut(&str, u8, &str) + Send,
    L: FnMut(&str, &str) + Send,
{
    match config.target.kind {
        TargetKind::LocalDocker => deploy_local(config, on_progress, on_log)
            .await
            .map_err(|e| EngineError::Local(e.to_string())),
        TargetKind::RemoteSsh => {
            let normalized_url = validate_deploy_config(config)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let install_base = validate_install_dir(&config.target.install_dir)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let ssh_cfg = config
                .target
                .ssh
                .as_ref()
                .ok_or_else(|| EngineError::Validation("请填写 SSH 连接信息".into()))?;

            let bundle_path = Path::new(&config.bundle_path);
            let deb_path = Path::new(&config.deb_path);
            let bundle_info = inspect_bundle(bundle_path)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            if bundle_info.kind != BundleKind::Full {
                return Err(EngineError::Validation("全新安装必须选择全量部署包，不能使用升级包".into()));
            }
            if !deb_path.is_file() {
                return Err(EngineError::Validation("请选择有效的客户端 .deb 安装包".into()));
            }

            on_progress("connect", 4, "正在建立 SSH 安全连接...");
            let client = SshClient::connect(ssh_cfg)
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            let ts = unique_suffix();
            let remote_bundle = format!("/tmp/chime_bundle_{ts}.tar.gz");
            let remote_deb = format!("/tmp/chime_client_{ts}.deb");
            let remote_env = format!("/tmp/chime_env_{ts}.env");
            let remote_override = format!("/tmp/chime_override_{ts}.yml");
            let remote_caddy = if config.proxy_mode == ProxyMode::AutoCaddy {
                Some(format!("/tmp/chime_caddy_{ts}.Caddyfile"))
            } else {
                None
            };

            on_progress("upload_bundle", 8, "正在上传 Chime 离线部署包...");
            client
                .upload_file(bundle_path, &remote_bundle, |sent, total| {
                    let ratio = if total > 0 { (sent * 14) / total } else { 0 };
                    let pct = (8 + ratio).min(22) as u8;
                    let mb_sent = sent / (1024 * 1024);
                    let mb_total = (total / (1024 * 1024)).max(1);
                    on_progress(
                        "upload_bundle",
                        pct,
                        &format!("正在上传离线包（{mb_sent} MB / {mb_total} MB）..."),
                    );
                })
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            on_progress("upload_deb", 23, "正在上传客户端 .deb 安装包...");
            client
                .upload_file(deb_path, &remote_deb, |sent, total| {
                    let ratio = if total > 0 { (sent * 5) / total } else { 0 };
                    let pct = (23 + ratio).min(28) as u8;
                    on_progress("upload_deb", pct, "正在上传客户端安装包...");
                })
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            let cookie_secret = generate_cookie_secret_hex();
            let gw_image = format!("chime-gateway:{}", bundle_info.version);
            let caddy_image = "caddy:2.10.2-alpine";
            let env_bytes = render_env_file(
                config,
                &normalized_url,
                &cookie_secret,
                "chime-runtime",
                "chime-gateway",
                "chime-caddy",
                &gw_image,
                caddy_image,
                config.bind_port,
            );
            let override_bytes = render_override_yml(
                config,
                "chime-gateway",
                "chime-caddy",
                caddy_image,
                config.bind_port,
            );
            client
                .upload_bytes(&remote_env, env_bytes.as_bytes())
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;
            client
                .upload_bytes(&remote_override, override_bytes.as_bytes())
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;
            if let Some(ref caddy_tmp) = remote_caddy {
                let domain = extract_host_without_port(&normalized_url);
                let caddy_bytes = render_caddyfile(&domain, "chime-gateway");
                client
                    .upload_bytes(caddy_tmp, caddy_bytes.as_bytes())
                    .await
                    .map_err(|e| EngineError::Ssh(e.to_string()))?;
            }

            let expected_arch = if bundle_info.arch == "unknown" {
                "amd64"
            } else {
                bundle_info.arch.as_str()
            };
            let script = build_remote_deploy_script(
                &install_base,
                &remote_bundle,
                &remote_deb,
                &remote_env,
                &remote_override,
                remote_caddy.as_deref(),
                config,
                expected_arch,
            );

            let mut final_install_dir = format!("{install_base}/Chime-{}", bundle_info.version);
            let cmd = format!("bash -s <<'__CHIME_DEPLOY__'\n{script}\n__CHIME_DEPLOY__");
            let exit_code = client
                .exec_streaming(&cmd, |stream, line| {
                    if let Some((stage, pct, msg)) = parse_stage_line(line) {
                        on_progress(&stage, pct, &msg);
                    } else if let Some(dir) = line.strip_prefix("CHIME_INSTALL_DIR=") {
                        final_install_dir = dir.trim().to_string();
                    } else {
                        on_log(stream, &redact_sensitive_line(line));
                    }
                })
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            if exit_code != 0 {
                return Err(EngineError::Ssh(format!(
                    "远程安装命令退出异常（exit {exit_code}），请展开部署日志查看最后几行报错"
                )));
            }

            Ok(DeployResult {
                success: true,
                install_dir: final_install_dir,
                public_url: normalized_url,
                proxy_mode: config.proxy_mode,
                bind_port: config.bind_port,
                gateway_container: "chime-gateway".into(),
                runtime_container: "chime-runtime".into(),
                proxy_network: config.proxy_network.clone(),
                init_ready: false,
                message: "远程部署成功，请打开网页并扫码登录".into(),
            })
        }
    }
}

pub async fn poll_init_once(
    target: &DeployTarget,
    install_dir: &str,
    attempts: u32,
) -> Result<InitWatchStatus, EngineError> {
    if INIT_POLL_IN_FLIGHT
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Ok(InitWatchStatus {
            ready: false,
            attempts,
            message: "正在检测初始化状态，请稍候...".into(),
        });
    }
    let _guard = PollGuard;

    match target.kind {
        TargetKind::LocalDocker => {
            let mut st = poll_local_init_once(install_dir)
                .await
                .map_err(|e| EngineError::Local(e.to_string()))?;
            st.attempts = attempts;
            Ok(st)
        }
        TargetKind::RemoteSsh => {
            let dir = validate_install_dir(install_dir)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let ssh_cfg = target
                .ssh
                .as_ref()
                .ok_or_else(|| EngineError::Validation("缺少 SSH 连接信息".into()))?;
            let fut = async {
                let client = SshClient::connect(ssh_cfg)
                    .await
                    .map_err(|e| EngineError::Ssh(e.to_string()))?;
                let script = build_remote_init_check_script(&dir);
                client
                    .exec_capture(&format!("bash -s <<'__CHIME_INIT__'\n{script}\n__CHIME_INIT__"))
                    .await
                    .map_err(|e| EngineError::Ssh(e.to_string()))
            };
            let (code, stdout, _) = tokio::time::timeout(Duration::from_secs(45), fut)
                .await
                .map_err(|_| EngineError::Ssh("远程初始化检测超时（45 秒），稍后将自动重试".into()))??;
            if code == 0 {
                Ok(InitWatchStatus {
                    ready: true,
                    attempts,
                    message: "离线初始化已完成！请刷新浏览器开始使用".into(),
                })
            } else {
                let last_line = stdout
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("等待扫码并进入主界面...");
                Ok(InitWatchStatus {
                    ready: false,
                    attempts,
                    message: redact_sensitive_line(last_line),
                })
            }
        }
    }
}

pub async fn run_upgrade<P, L>(
    target: &DeployTarget,
    install_dir: &str,
    upgrade_bundle_path: &str,
    mut on_progress: P,
    mut on_log: L,
) -> Result<String, EngineError>
where
    P: FnMut(&str, u8, &str) + Send,
    L: FnMut(&str, &str) + Send,
{
    let bundle_path = Path::new(upgrade_bundle_path);
    let _info = inspect_bundle(bundle_path).map_err(|e| EngineError::Validation(e.to_string()))?;

    match target.kind {
        TargetKind::LocalDocker => upgrade_local(install_dir, upgrade_bundle_path, on_progress, on_log)
            .await
            .map_err(|e| EngineError::Local(e.to_string())),
        TargetKind::RemoteSsh => {
            let dir = validate_install_dir(install_dir)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let ssh_cfg = target
                .ssh
                .as_ref()
                .ok_or_else(|| EngineError::Validation("缺少 SSH 连接信息".into()))?;
            on_progress("connect", 5, "正在连接远程服务器...");
            let client = SshClient::connect(ssh_cfg)
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            let remote_tar = format!("/tmp/chime_upgrade_{}.tar.gz", unique_suffix());
            on_progress("upload", 12, "正在上传升级包...");
            client
                .upload_file(bundle_path, &remote_tar, |sent, total| {
                    let pct = if total > 0 {
                        (12 + (sent * 35) / total).min(47) as u8
                    } else {
                        20
                    };
                    on_progress("upload", pct, "正在上传升级包...");
                })
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            let script = build_remote_upgrade_script(&dir, &remote_tar);
            let exit_code = client
                .exec_streaming(&format!("bash -s <<'__CHIME_UPG__'\n{script}\n__CHIME_UPG__"), |stream, line| {
                    if let Some((stage, pct, msg)) = parse_stage_line(line) {
                        on_progress(&stage, pct, &msg);
                    } else {
                        on_log(stream, &redact_sensitive_line(line));
                    }
                })
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            if exit_code != 0 {
                return Err(EngineError::Ssh(format!("升级失败（exit {exit_code}）")));
            }
            Ok("升级完成！服务已平滑重启".into())
        }
    }
}

pub async fn run_uninstall<P, L>(
    target: &DeployTarget,
    install_dir: &str,
    opts: &UninstallOptions,
    mut on_progress: P,
    mut on_log: L,
) -> Result<String, EngineError>
where
    P: FnMut(&str, u8, &str) + Send,
    L: FnMut(&str, &str) + Send,
{
    match target.kind {
        TargetKind::LocalDocker => uninstall_local(install_dir, opts, on_progress, on_log)
            .await
            .map_err(|e| EngineError::Local(e.to_string())),
        TargetKind::RemoteSsh => {
            let dir = validate_install_dir(install_dir)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let ssh_cfg = target
                .ssh
                .as_ref()
                .ok_or_else(|| EngineError::Validation("缺少 SSH 连接信息".into()))?;
            on_progress("connect", 5, "正在连接远程服务器...");
            let client = SshClient::connect(ssh_cfg)
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            let script = build_remote_uninstall_script(&dir, opts);
            let exit_code = client
                .exec_streaming(
                    &format!("bash -s <<'__CHIME_UNINST__'\n{script}\n__CHIME_UNINST__"),
                    |stream, line| {
                        if let Some((stage, pct, msg)) = parse_stage_line(line) {
                            on_progress(&stage, pct, &msg);
                        } else {
                            on_log(stream, &redact_sensitive_line(line));
                        }
                    },
                )
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;

            if exit_code != 0 {
                return Err(EngineError::Ssh(format!("远程卸载失败（exit {exit_code}）")));
            }
            Ok("远程卸载与清理完成".into())
        }
    }
}

pub async fn run_doctor(target: &DeployTarget, install_dir: &str) -> Result<DoctorReport, EngineError> {
    match target.kind {
        TargetKind::LocalDocker => local_doctor(install_dir)
            .await
            .map_err(|e| EngineError::Local(e.to_string())),
        TargetKind::RemoteSsh => {
            let dir = validate_install_dir(install_dir)
                .map_err(|e| EngineError::Validation(e.to_string()))?;
            let ssh_cfg = target
                .ssh
                .as_ref()
                .ok_or_else(|| EngineError::Validation("缺少 SSH 连接信息".into()))?;
            let client = SshClient::connect(ssh_cfg)
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;
            let script = build_remote_doctor_script(&dir);
            let (_, stdout, stderr) = client
                .exec_capture(&format!("bash -s <<'__CHIME_DOC__'\n{script}\n__CHIME_DOC__"))
                .await
                .map_err(|e| EngineError::Ssh(e.to_string()))?;
            let combined: String = format!("{stdout}\n{stderr}")
                .lines()
                .map(redact_sensitive_line)
                .collect::<Vec<_>>()
                .join("\n");
            let (status_output, doctor_output) = match combined.split_once("=== DOCTOR ===") {
                Some((s, d)) => (s.replace("=== STATUS ===", "").trim().to_string(), d.trim().to_string()),
                None => (combined.clone(), String::new()),
            };
            Ok(DoctorReport {
                install_dir: dir,
                public_url: String::new(),
                status_output,
                doctor_output,
                raw_redacted: combined,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_sensitive_lines() {
        assert_eq!(redact_sensitive_line("WEB_PASSWORD='abc'"), "WEB_PASSWORD=<已脱敏>");
        assert_eq!(
            redact_sensitive_line("SERVERCHAN_SENDKEY=SCT12345"),
            "SERVERCHAN_SENDKEY=<已脱敏>"
        );
        assert_eq!(redact_sensitive_line("WEB_PUBLIC_URL=https://chat.example.org"), "WEB_PUBLIC_URL=https://chat.example.org");
    }

    #[test]
    fn test_parse_stage_line() {
        let parsed = parse_stage_line("@@CHIME_STAGE:images:42:正在导入镜像");
        assert_eq!(parsed, Some(("images".into(), 42, "正在导入镜像".into())));
        assert_eq!(parse_stage_line("normal log"), None);
    }
}
