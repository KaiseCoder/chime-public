use crate::inspect::inspect_bundle;
use crate::model::{DeployConfig, DeployResult, DoctorReport, InitWatchStatus, ProbeReport, ProxyMode};
use crate::scripts::{
    generate_cookie_secret_hex, render_caddyfile, render_env_file, render_override_yml,
};
use crate::validate::{extract_host_without_port, validate_deploy_config};
use flate2::read::GzDecoder;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use tar::Archive;
use thiserror::Error;
use tokio::process::Command;

#[derive(Debug, Error)]
pub enum LocalError {
    #[error("本机命令执行失败：{0}")]
    Command(String),
    #[error("文件操作失败：{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(String),
}

pub fn build_local_path_env() -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    if cfg!(target_os = "macos") {
        let home = std::env::var("HOME").unwrap_or_default();
        let extra = format!(
            "/opt/homebrew/bin:/usr/local/bin:/Applications/OrbStack.app/Contents/MacOS/xbin:{home}/.orbstack/bin"
        );
        if base.is_empty() {
            extra
        } else {
            format!("{extra}:{base}")
        }
    } else {
        base
    }
}

pub fn default_local_install_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        PathBuf::from(home).join("Chime")
    } else {
        PathBuf::from("Chime")
    }
}

fn docker_cmd() -> Command {
    let mut cmd = Command::new("docker");
    cmd.env("PATH", build_local_path_env());
    cmd
}

async fn run_capture(program: &str, args: &[&str], cwd: Option<&Path>) -> (bool, String, String) {
    let mut cmd = Command::new(program);
    cmd.env("PATH", build_local_path_env());
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    match cmd.output().await {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Err(e) => (false, String::new(), e.to_string()),
    }
}

pub async fn probe_local(install_dir_hint: &str) -> Result<ProbeReport, LocalError> {
    let os_name = std::env::consts::OS.to_string();
    let is_macos = cfg!(target_os = "macos");
    let is_windows = cfg!(target_os = "windows");
    let arch = std::env::consts::ARCH.to_string();
    let os_pretty = if is_macos {
        "macOS (Apple)".to_string()
    } else if is_windows {
        "Windows (Docker Desktop)".to_string()
    } else {
        "Linux (本机)".to_string()
    };

    let (docker_installed, _, _) = run_capture("docker", &["--version"], None).await;
    let (docker_running, _, _) = if docker_installed {
        run_capture("docker", &["info"], None).await
    } else {
        (false, String::new(), String::new())
    };
    let (compose_v2, _, _) = if docker_installed {
        run_capture("docker", &["compose", "version"], None).await
    } else {
        (false, String::new(), String::new())
    };

    let docker_networks = if docker_running {
        let (ok, out, _) = run_capture("docker", &["network", "ls", "--format", "{{.Name}}"], None).await;
        if ok {
            out.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let base_dir = if install_dir_hint.trim().is_empty() || install_dir_hint.trim() == "/opt/chime" {
        default_local_install_dir()
    } else {
        PathBuf::from(install_dir_hint.trim())
    };
    let mut existing_install_dirs = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&base_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join(".env").is_file() {
                existing_install_dirs.push(p.display().to_string());
            }
        }
    }

    Ok(ProbeReport {
        os_name,
        os_pretty,
        arch,
        is_macos,
        is_windows,
        mem_total_mb: 0,
        swap_total_mb: 0,
        disk_avail_mb: 0,
        docker_installed,
        docker_running,
        compose_v2,
        port_80_in_use: false,
        port_443_in_use: false,
        port_6088_in_use: false,
        is_root: false,
        has_sudo: false,
        lan_ips: Vec::new(),
        docker_networks,
        existing_install_dirs,
        ssh_fingerprint: None,
    })
}

pub async fn deploy_local<P, L>(
    config: &DeployConfig,
    mut on_progress: P,
    mut on_log: L,
) -> Result<DeployResult, LocalError>
where
    P: FnMut(&str, u8, &str) + Send,
    L: FnMut(&str, &str) + Send,
{
    let normalized_url = validate_deploy_config(config).map_err(|e| LocalError::Invalid(e.to_string()))?;
    let bundle_path = Path::new(&config.bundle_path);
    let deb_path = Path::new(&config.deb_path);
    let bundle_info = inspect_bundle(bundle_path).map_err(|e| LocalError::Invalid(e.to_string()))?;

    let install_base = if config.target.install_dir.trim().is_empty() || config.target.install_dir.trim() == "/opt/chime" {
        default_local_install_dir()
    } else {
        PathBuf::from(config.target.install_dir.trim())
    };
    std::fs::create_dir_all(&install_base)?;

    on_progress("extract", 20, "正在解压离线部署包...");
    on_log("stdout", &format!("目标目录：{}", install_base.display()));

    let top_dir_name = format!("Chime-{}", bundle_info.version);
    {
        let file = File::open(bundle_path)?;
        let gz = GzDecoder::new(BufReader::new(file));
        let mut archive = Archive::new(gz);
        archive.unpack(&install_base)?;
    }

    let mut target_dir = install_base.join(&top_dir_name);
    if !target_dir.is_dir() {
        target_dir = install_base.clone();
    }

    let vendor_dir = target_dir.join("runtime/vendor");
    std::fs::create_dir_all(&vendor_dir)?;
    std::fs::copy(deb_path, vendor_dir.join("client.deb"))?;

    let gw_img = std::fs::read_to_string(target_dir.join("gateway-image.txt"))?
        .trim()
        .to_string();
    let base_img = std::fs::read_to_string(target_dir.join("runtime-base-image.txt"))?
        .trim()
        .to_string();
    let rt_img = format!("chime-runtime:{}", bundle_info.version);

    on_progress("images", 42, "正在离线导入网关与运行底座镜像...");
    for img_tar in ["images/chime-gateway.tar", "images/chime-runtime-base.tar"] {
        let tar_file = target_dir.join(img_tar);
        let (ok, out, err) = run_capture("docker", &["load", "-i", &tar_file.to_string_lossy()], Some(&target_dir)).await;
        if !out.trim().is_empty() {
            on_log("stdout", out.trim());
        }
        if !ok {
            return Err(LocalError::Command(format!("导入镜像 {img_tar} 失败：{err}")));
        }
    }
    if config.proxy_mode == ProxyMode::AutoCaddy && target_dir.join("images/chime-caddy.tar").is_file() {
        let tar_file = target_dir.join("images/chime-caddy.tar");
        let (ok, _, err) = run_capture("docker", &["load", "-i", &tar_file.to_string_lossy()], Some(&target_dir)).await;
        if !ok {
            return Err(LocalError::Command(format!("导入 Caddy 镜像失败：{err}")));
        }
    }

    on_progress("build_runtime", 65, &format!("正在打包本地运行镜像 {rt_img}..."));
    let build_arg = format!("RUNTIME_BASE_IMAGE={base_img}");
    let (ok, out, err) = run_capture(
        "docker",
        &["build", "--pull=false", "--build-arg", &build_arg, "-t", &rt_img, "runtime"],
        Some(&target_dir),
    )
    .await;
    if !out.trim().is_empty() {
        on_log("stdout", out.trim());
    }
    if !ok {
        return Err(LocalError::Command(format!("构建运行镜像失败（请核对 .deb 架构）：{err}")));
    }

    on_progress("config", 78, "正在写入配置文件...");
    let cookie_secret = generate_cookie_secret_hex();
    let env_content = render_env_file(
        config,
        &normalized_url,
        &cookie_secret,
        "chime-runtime",
        "chime-gateway",
        "chime-caddy",
        &gw_img,
        "caddy:2.10.2-alpine",
        config.bind_port,
    );
    std::fs::write(target_dir.join(".env"), env_content)?;

    let override_content = render_override_yml(
        config,
        "chime-gateway",
        "chime-caddy",
        "caddy:2.10.2-alpine",
        config.bind_port,
    );
    std::fs::write(target_dir.join("docker-compose.override.yml"), override_content)?;

    if config.proxy_mode == ProxyMode::AutoCaddy {
        let domain = extract_host_without_port(&normalized_url);
        let caddy_dir = target_dir.join("caddy");
        std::fs::create_dir_all(&caddy_dir)?;
        std::fs::create_dir_all(target_dir.join("data/caddy/data"))?;
        std::fs::create_dir_all(target_dir.join("data/caddy/config"))?;
        std::fs::write(caddy_dir.join("Caddyfile"), render_caddyfile(&domain, "chime-gateway"))?;
    }

    std::fs::create_dir_all(target_dir.join("data/runtime"))?;
    std::fs::create_dir_all(target_dir.join("data/app/media_cache"))?;

    on_progress("start", 88, "正在启动本机 Docker 容器...");
    let compose_file = if cfg!(target_os = "macos") && target_dir.join("docker-compose.mac.yml").is_file() {
        "docker-compose.mac.yml"
    } else {
        "docker-compose.yml"
    };
    let mut cmd = docker_cmd();
    cmd.current_dir(&target_dir);
    cmd.args([
        "compose",
        "-f",
        compose_file,
        "-f",
        "docker-compose.override.yml",
        "up",
        "-d",
        "--remove-orphans",
    ]);
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(LocalError::Command(
            String::from_utf8_lossy(&out.stderr).to_string(),
        ));
    }

    on_progress("ready", 100, "本机服务已启动！请打开网页完成扫码登录");
    Ok(DeployResult {
        success: true,
        install_dir: target_dir.display().to_string(),
        public_url: normalized_url,
        proxy_mode: config.proxy_mode,
        bind_port: config.bind_port,
        gateway_container: "chime-gateway".into(),
        runtime_container: "chime-runtime".into(),
        proxy_network: config.proxy_network.clone(),
        init_ready: false,
        message: "本机服务已启动，请打开网页并完成扫码登录".into(),
    })
}

pub async fn poll_local_init_once(install_dir: &str) -> Result<InitWatchStatus, LocalError> {
    let dir = Path::new(install_dir);
    let sync_file = dir.join("data/app/sync_state.json");
    if sync_file.is_file() && sync_file.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        return Ok(InitWatchStatus {
            ready: true,
            attempts: 1,
            message: "初始化同步已完成".into(),
        });
    }
    let compose_file = if cfg!(target_os = "macos") && dir.join("docker-compose.mac.yml").is_file() {
        "docker-compose.mac.yml"
    } else {
        "docker-compose.yml"
    };
    let (ok, _, _) = run_capture(
        "docker",
        &["compose", "-f", compose_file, "--profile", "tools", "run", "--rm", "chime-init"],
        Some(dir),
    )
    .await;
    if ok {
        let _ = run_capture("docker", &["compose", "-f", compose_file, "restart", "chime-gateway"], Some(dir)).await;
        return Ok(InitWatchStatus {
            ready: true,
            attempts: 1,
            message: "离线初始化已完成！请刷新网页开始使用".into(),
        });
    }
    Ok(InitWatchStatus {
        ready: false,
        attempts: 1,
        message: "等待客户端扫码并进入主界面...".into(),
    })
}

pub async fn local_doctor(install_dir: &str) -> Result<DoctorReport, LocalError> {
    let dir = Path::new(install_dir);
    let (_, ps_out, ps_err) = run_capture("docker", &["compose", "ps"], Some(dir)).await;
    let combined = format!("{ps_out}\n{ps_err}");
    Ok(DoctorReport {
        install_dir: install_dir.to_string(),
        public_url: String::new(),
        status_output: combined.clone(),
        doctor_output: "本机容器状态已采集".into(),
        raw_redacted: combined,
    })
}
