use crate::engine::redact_sensitive_line;
use crate::model::{
    DeployConfig, DeployResult, DoctorReport, InitWatchStatus, ProbeReport, ProxyMode, UninstallOptions,
};
use crate::scripts::{
    generate_cookie_secret_hex, render_caddyfile, render_env_file, render_override_yml,
};
use crate::validate::{extract_host_without_port, is_private_ipv4, validate_deploy_config};
use flate2::read::GzDecoder;
use rand::RngCore;
use std::fs::File;
use std::io::BufReader;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tar::Archive;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader as AsyncBufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
            "/opt/homebrew/bin:/usr/local/bin:/Applications/Docker.app/Contents/Resources/bin:{home}/.docker/bin:/Applications/OrbStack.app/Contents/MacOS/xbin:{home}/.orbstack/bin"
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

fn apply_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

fn set_private_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn update_env_gateway_image(env_content: &str, new_image: &str) -> String {
    let mut found = false;
    let mut lines: Vec<String> = env_content
        .lines()
        .map(|line| {
            if line.starts_with("CHIME_GATEWAY_IMAGE=") {
                found = true;
                format!("CHIME_GATEWAY_IMAGE={new_image}")
            } else {
                line.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("CHIME_GATEWAY_IMAGE={new_image}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run_capture_timeout(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout_secs: u64,
) -> (bool, String, String) {
    let mut cmd = Command::new(program);
    cmd.env("PATH", build_local_path_env());
    apply_no_window(&mut cmd);
    cmd.kill_on_drop(true);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    match tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(out)) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Ok(Err(e)) => (false, String::new(), e.to_string()),
        Err(_) => (false, String::new(), format!("命令执行超时（{timeout_secs} 秒）")),
    }
}

async fn run_streaming<L>(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    on_log: &mut L,
) -> (bool, String)
where
    L: FnMut(&str, &str),
{
    let mut cmd = Command::new(program);
    cmd.env("PATH", build_local_path_env());
    apply_no_window(&mut cmd);
    cmd.kill_on_drop(true);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (false, e.to_string()),
    };

    let (tx, mut rx) = mpsc::unbounded_channel::<(&'static str, String)>();

    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        tokio::spawn(async move {
            let mut lines = AsyncBufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx_out.send(("stdout", line)).is_err() {
                    break;
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx.clone();
        tokio::spawn(async move {
            let mut lines = AsyncBufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if tx_err.send(("stderr", line)).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let mut tail_err: Vec<String> = Vec::new();
    while let Some((stream, line)) = rx.recv().await {
        let clean = redact_sensitive_line(&line);
        if stream == "stderr" && !clean.trim().is_empty() {
            if tail_err.len() >= 15 {
                tail_err.remove(0);
            }
            tail_err.push(clean.clone());
        }
        on_log(stream, &clean);
    }

    match child.wait().await {
        Ok(st) => (st.success(), tail_err.join("\n")),
        Err(e) => (false, e.to_string()),
    }
}

fn detect_local_lan_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("223.5.5.5:53").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if is_private_ipv4(&ip) && ip != "127.0.0.1" {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

fn ensure_local_machine_id(target_dir: &Path) -> Result<(), LocalError> {
    let mid_path = target_dir.join(".machine-id");
    let has_content = std::fs::metadata(&mid_path)
        .map(|m| m.is_file() && m.len() >= 16)
        .unwrap_or(false);
    if !has_content {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        std::fs::write(&mid_path, format!("{}\n", hex::encode(bytes)))?;
    }
    Ok(())
}

pub fn generate_windows_local_compose(base_compose_yml: &str) -> String {
    let mut out = base_compose_yml
        .replace("./data/runtime:", "chime-runtime-data:")
        .replace("./data/app:", "chime-app-data:")
        .replace("/etc/machine-id:", "./.machine-id:");

    if let Some(pos) = out.rfind("\nvolumes:") {
        let insert_at = pos + "\nvolumes:".len();
        let volumes_tail = &out[insert_at..];
        let mut to_insert = String::new();
        if !volumes_tail.contains("chime-runtime-data:") {
            to_insert.push_str("\n  chime-runtime-data:");
        }
        if !volumes_tail.contains("chime-app-data:") {
            to_insert.push_str("\n  chime-app-data:");
        }
        if !to_insert.is_empty() {
            out.insert_str(insert_at, &to_insert);
        }
    } else {
        out.push_str("\nvolumes:\n  chime-runtime-data:\n  chime-app-data:\n");
    }
    out
}

pub fn select_local_compose_file(dir: &Path) -> &'static str {
    if cfg!(target_os = "macos") {
        if dir.join("docker-compose.mac.yml").is_file() {
            "docker-compose.mac.yml"
        } else if dir.join("docker-compose.local.yml").is_file() {
            "docker-compose.local.yml"
        } else {
            "docker-compose.yml"
        }
    } else if cfg!(target_os = "windows") && dir.join("docker-compose.local.yml").is_file() {
        "docker-compose.local.yml"
    } else {
        "docker-compose.yml"
    }
}

fn resolve_unpacked_target_dir(install_base: &Path) -> Result<PathBuf, LocalError> {
    if install_base.join("gateway-image.txt").is_file() {
        return Ok(install_base.to_path_buf());
    }
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(install_base) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("gateway-image.txt").is_file() {
                let mtime = p
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                candidates.push((mtime, p));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates
        .into_iter()
        .next()
        .map(|(_, p)| p)
        .ok_or_else(|| LocalError::Invalid("解压后未找到 Chime 部署目录（缺少 gateway-image.txt）".into()))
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

    let (docker_installed, _, _) = run_capture_timeout("docker", &["--version"], None, 8).await;
    let (docker_running, _, _) = if docker_installed {
        run_capture_timeout("docker", &["info"], None, 10).await
    } else {
        (false, String::new(), String::new())
    };
    let (compose_v2, _, _) = if docker_installed {
        run_capture_timeout("docker", &["compose", "version"], None, 8).await
    } else {
        (false, String::new(), String::new())
    };

    let docker_networks = if docker_running {
        let (ok, out, _) =
            run_capture_timeout("docker", &["network", "ls", "--format", "{{.Name}}"], None, 8).await;
        if ok {
            out.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let lan_ips = detect_local_lan_ips();
    let port_6088_in_use = TcpListener::bind(("127.0.0.1", 6088)).is_err();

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
        port_6088_in_use,
        is_root: false,
        has_sudo: false,
        lan_ips,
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
    let bundle_path = PathBuf::from(&config.bundle_path);
    let deb_path = PathBuf::from(&config.deb_path);
    if !bundle_path.is_file() {
        return Err(LocalError::Invalid("部署包文件不存在".into()));
    }
    if !deb_path.is_file() {
        return Err(LocalError::Invalid("客户端 .deb 安装包不存在".into()));
    }

    let install_base = if config.target.install_dir.trim().is_empty() || config.target.install_dir.trim() == "/opt/chime" {
        default_local_install_dir()
    } else {
        PathBuf::from(config.target.install_dir.trim())
    };
    std::fs::create_dir_all(&install_base)?;

    on_progress("extract", 20, "正在解压离线部署包...");
    on_log("stdout", &format!("目标目录：{}", install_base.display()));

    let bundle_for_unpack = bundle_path.clone();
    let base_for_unpack = install_base.clone();
    let target_dir = tokio::task::spawn_blocking(move || -> Result<PathBuf, LocalError> {
        let file = File::open(&bundle_for_unpack)?;
        let gz = GzDecoder::new(BufReader::with_capacity(1024 * 1024, file));
        let mut archive = Archive::new(gz);
        archive.unpack(&base_for_unpack)?;
        resolve_unpacked_target_dir(&base_for_unpack)
    })
    .await
    .map_err(|e| LocalError::Command(format!("解压线程异常：{e}")))??;

    let vendor_dir = target_dir.join("runtime/vendor");
    std::fs::create_dir_all(&vendor_dir)?;
    std::fs::copy(&deb_path, vendor_dir.join("client.deb"))?;

    let gw_img = std::fs::read_to_string(target_dir.join("gateway-image.txt"))?
        .trim()
        .to_string();
    let base_img = std::fs::read_to_string(target_dir.join("runtime-base-image.txt"))?
        .trim()
        .to_string();
    let ver = gw_img
        .strip_prefix("chime-gateway:")
        .filter(|v| !v.is_empty())
        .unwrap_or("local");
    let rt_img = format!("chime-runtime:{ver}");

    on_progress("images", 42, "正在离线导入网关与运行底座镜像...");
    for img_tar in ["images/chime-gateway.tar", "images/chime-runtime-base.tar"] {
        let tar_file = target_dir.join(img_tar);
        let tar_arg = tar_file.to_string_lossy().to_string();
        let (ok, err_tail) = run_streaming("docker", &["load", "-i", &tar_arg], Some(&target_dir), &mut on_log).await;
        if !ok {
            return Err(LocalError::Command(format!("导入镜像 {img_tar} 失败：{err_tail}")));
        }
    }
    if config.proxy_mode == ProxyMode::AutoCaddy && target_dir.join("images/chime-caddy.tar").is_file() {
        let tar_file = target_dir.join("images/chime-caddy.tar");
        let tar_arg = tar_file.to_string_lossy().to_string();
        let (ok, err_tail) = run_streaming("docker", &["load", "-i", &tar_arg], Some(&target_dir), &mut on_log).await;
        if !ok {
            return Err(LocalError::Command(format!("导入 Caddy 镜像失败：{err_tail}")));
        }
    }

    on_progress("build_runtime", 65, &format!("正在打包本地运行镜像 {rt_img}..."));
    let build_arg = format!("RUNTIME_BASE_IMAGE={base_img}");
    let (ok, err_tail) = run_streaming(
        "docker",
        &["build", "--pull=false", "--build-arg", &build_arg, "-t", &rt_img, "runtime"],
        Some(&target_dir),
        &mut on_log,
    )
    .await;
    if !ok {
        return Err(LocalError::Command(format!("构建运行镜像失败（请核对 .deb 架构）：{err_tail}")));
    }

    on_progress("config", 78, "正在写入配置文件...");
    ensure_local_machine_id(&target_dir)?;

    let needs_local_compose = (cfg!(target_os = "windows")
        || (cfg!(target_os = "macos") && !target_dir.join("docker-compose.mac.yml").is_file()))
        && target_dir.join("docker-compose.yml").is_file();
    if needs_local_compose {
        let base_yml = std::fs::read_to_string(target_dir.join("docker-compose.yml"))?;
        let local_yml = generate_windows_local_compose(&base_yml);
        std::fs::write(target_dir.join("docker-compose.local.yml"), local_yml)?;
    }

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
    let env_path = target_dir.join(".env");
    std::fs::write(&env_path, env_content)?;
    set_private_file_permissions(&env_path);

    let compose_file = select_local_compose_file(&target_dir);
    let skip_override = compose_file == "docker-compose.mac.yml"
        && matches!(config.proxy_mode, ProxyMode::LocalReverseProxy | ProxyMode::LanDirect);

    if !skip_override {
        let override_content = render_override_yml(
            config,
            "chime-gateway",
            "chime-caddy",
            "caddy:2.10.2-alpine",
            config.bind_port,
        );
        std::fs::write(target_dir.join("docker-compose.override.yml"), override_content)?;
    }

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
    let mut compose_args = vec!["compose", "-f", compose_file];
    if !skip_override {
        compose_args.push("-f");
        compose_args.push("docker-compose.override.yml");
    }
    compose_args.extend(["up", "-d", "--remove-orphans"]);
    let (ok, err_tail) = run_streaming("docker", &compose_args, Some(&target_dir), &mut on_log).await;
    if !ok {
        return Err(LocalError::Command(err_tail));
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

    let (synced, _, _) = run_capture_timeout(
        "docker",
        &["exec", "chime-gateway", "test", "-s", "/app_data/sync_state.json"],
        Some(dir),
        10,
    )
    .await;
    if synced {
        return Ok(InitWatchStatus {
            ready: true,
            attempts: 1,
            message: "初始化同步已完成".into(),
        });
    }

    let (db_ok, db_out, _) = run_capture_timeout(
        "docker",
        &[
            "exec",
            "chime-runtime",
            "sh",
            "-c",
            "find /config -maxdepth 6 -type f -path '*/db_storage/message/message_0.db' -size +4095c 2>/dev/null | head -n 1",
        ],
        Some(dir),
        10,
    )
    .await;
    if !db_ok || db_out.trim().is_empty() {
        return Ok(InitWatchStatus {
            ready: false,
            attempts: 1,
            message: "等待客户端扫码并进入主界面...".into(),
        });
    }

    let compose_file = select_local_compose_file(dir);
    let (ok, out, err) = run_capture_timeout(
        "docker",
        &["compose", "-f", compose_file, "--profile", "tools", "run", "--rm", "chime-init"],
        Some(dir),
        45,
    )
    .await;
    if ok {
        let _ = run_capture_timeout(
            "docker",
            &["compose", "-f", compose_file, "restart", "chime-gateway"],
            Some(dir),
            20,
        )
        .await;
        return Ok(InitWatchStatus {
            ready: true,
            attempts: 1,
            message: "离线初始化已完成！请刷新网页开始使用".into(),
        });
    }

    let msg = err
        .lines()
        .chain(out.lines())
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(redact_sensitive_line)
        .unwrap_or_else(|| "检测到已登录，正在等待主消息库落盘...".to_string());
    Ok(InitWatchStatus {
        ready: false,
        attempts: 1,
        message: msg,
    })
}

pub async fn upgrade_local<P, L>(
    install_dir: &str,
    upgrade_bundle_path: &str,
    mut on_progress: P,
    mut on_log: L,
) -> Result<String, LocalError>
where
    P: FnMut(&str, u8, &str) + Send,
    L: FnMut(&str, &str) + Send,
{
    let dir = Path::new(install_dir.trim());
    let env_path = dir.join(".env");
    if !dir.is_dir() || !env_path.is_file() {
        return Err(LocalError::Invalid("原 Chime 安装目录无效（未找到 .env 文件）".into()));
    }
    let bundle_path = PathBuf::from(upgrade_bundle_path);
    if !bundle_path.is_file() {
        return Err(LocalError::Invalid("升级压缩包不存在".into()));
    }

    on_progress("extract", 15, "正在解压本机升级包...");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(1);
    let tmp_dir = std::env::temp_dir().join(format!("chime_local_upg_{}_{}", std::process::id(), stamp));
    std::fs::create_dir_all(&tmp_dir)?;
    let _guard = TempDirGuard(tmp_dir.clone());

    let bundle_for_unpack = bundle_path.clone();
    let tmp_for_unpack = tmp_dir.clone();
    let pkg_dir = tokio::task::spawn_blocking(move || -> Result<PathBuf, LocalError> {
        let file = File::open(&bundle_for_unpack)?;
        let gz = GzDecoder::new(BufReader::with_capacity(1024 * 1024, file));
        let mut archive = Archive::new(gz);
        archive.unpack(&tmp_for_unpack)?;
        resolve_unpacked_target_dir(&tmp_for_unpack)
    })
    .await
    .map_err(|e| LocalError::Command(format!("解压线程异常：{e}")))??;

    let new_img = std::fs::read_to_string(pkg_dir.join("gateway-image.txt"))?
        .trim()
        .to_string();
    if new_img.is_empty() {
        return Err(LocalError::Invalid("升级包 gateway-image.txt 为空".into()));
    }
    let gw_tar = pkg_dir.join("images/chime-gateway.tar");
    if !gw_tar.is_file() {
        return Err(LocalError::Invalid("升级包缺少 images/chime-gateway.tar".into()));
    }

    on_progress("images", 45, &format!("正在导入新版网关镜像 {new_img}..."));
    let tar_arg = gw_tar.to_string_lossy().to_string();
    let (ok, err_tail) = run_streaming("docker", &["load", "-i", &tar_arg], Some(dir), &mut on_log).await;
    if !ok {
        return Err(LocalError::Command(format!("导入新版网关镜像失败：{err_tail}")));
    }

    on_progress("config", 70, "正在更新本地配置版本...");
    let old_env = std::fs::read_to_string(&env_path)?;
    let new_env = update_env_gateway_image(&old_env, &new_img);
    std::fs::write(&env_path, new_env)?;
    set_private_file_permissions(&env_path);

    let compose_file = select_local_compose_file(dir);
    let mut compose_args = vec!["compose", "-f", compose_file];
    if compose_file != "docker-compose.mac.yml" && dir.join("docker-compose.override.yml").is_file() {
        compose_args.push("-f");
        compose_args.push("docker-compose.override.yml");
    }
    compose_args.extend(["up", "-d", "--no-deps", "--force-recreate", "chime-gateway"]);

    on_progress("restart", 85, "正在平滑重启 chime-gateway...");
    let (ok, err_tail) = run_streaming("docker", &compose_args, Some(dir), &mut on_log).await;
    if !ok {
        return Err(LocalError::Command(format!("重启网关失败：{err_tail}")));
    }

    on_progress("upgrade_done", 100, "本机升级完成！");
    Ok(format!("本机升级完成，当前网关镜像：{new_img}"))
}

pub fn is_chime_owned_image(repo_tag: &str) -> bool {
    let s = repo_tag.trim();
    s.starts_with("chime-gateway:")
        || s.starts_with("chime-runtime:")
        || s.starts_with("chime-runtime-base:")
}

pub fn is_safe_chime_dir_for_removal(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.parent().is_none() {
        return false;
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        if Path::new(&home) == dir {
            return false;
        }
    }
    let has_marker = [
        "docker-compose.yml",
        "docker-compose.local.yml",
        "docker-compose.mac.yml",
        ".env",
        "gateway-image.txt",
    ]
    .iter()
    .any(|m| dir.join(m).is_file());
    has_marker
}

pub async fn uninstall_local<P, L>(
    install_dir: &str,
    opts: &UninstallOptions,
    mut on_progress: P,
    mut on_log: L,
) -> Result<String, LocalError>
where
    P: FnMut(&str, u8, &str) + Send,
    L: FnMut(&str, &str) + Send,
{
    let dir = Path::new(install_dir.trim());
    if !is_safe_chime_dir_for_removal(dir) {
        return Err(LocalError::Invalid(
            "未检测到有效的 Chime 安装目录（缺少 compose/.env/gateway-image.txt），已安全中止".into(),
        ));
    }

    on_progress("stop", 20, "正在停止并移除本机 Chime 容器与网络...");
    let compose_file = select_local_compose_file(dir);
    let mut args = vec!["compose", "-f", compose_file];
    if compose_file != "docker-compose.mac.yml" && dir.join("docker-compose.override.yml").is_file() {
        args.push("-f");
        args.push("docker-compose.override.yml");
    }
    args.push("down");
    if opts.purge_data {
        args.push("-v");
    }
    args.push("--remove-orphans");

    let (ok, err_tail) = run_streaming("docker", &args, Some(dir), &mut on_log).await;
    if !ok {
        return Err(LocalError::Command(format!("移除容器失败：{err_tail}")));
    }

    if opts.purge_data {
        on_progress("purge_data", 48, "正在清理本地数据目录与配置...");
        let data_dir = dir.join("data");
        if data_dir.exists() {
            let _ = std::fs::remove_dir_all(&data_dir);
        }
        let env_file = dir.join(".env");
        if env_file.is_file() {
            let _ = std::fs::remove_file(&env_file);
        }
    }

    if opts.remove_images {
        on_progress("remove_images", 74, "正在清理 Chime 相关 Docker 镜像...");
        let (img_ok, img_out, _) = run_capture_timeout(
            "docker",
            &["images", "--format", "{{.Repository}}:{{.Tag}}"],
            Some(dir),
            15,
        )
        .await;
        if img_ok {
            let mut removed = Vec::new();
            for line in img_out.lines() {
                let tag = line.trim();
                if is_chime_owned_image(tag) && !removed.iter().any(|x| x == tag) {
                    let _ = run_streaming("docker", &["rmi", "-f", tag], Some(dir), &mut on_log).await;
                    removed.push(tag.to_string());
                }
            }
        }
    }

    if opts.remove_dir && opts.purge_data {
        on_progress("remove_dir", 92, "正在删除安装目录...");
        std::fs::remove_dir_all(dir)?;
    }

    on_progress("uninstall_done", 100, "卸载与清理完成");
    let summary = match (opts.purge_data, opts.remove_images, opts.remove_dir && opts.purge_data) {
        (true, true, true) => "已彻底移除容器、数据卷、Chime 镜像及安装目录",
        (true, true, false) => "已移除容器、数据卷及 Chime 镜像（安装目录已保留）",
        (true, false, true) => "已移除容器、数据卷及安装目录（Docker 镜像已保留）",
        (true, false, false) => "已移除容器与数据卷（Docker 镜像与安装目录已保留）",
        (false, true, _) => "已移除容器与 Chime 镜像（本地数据与配置已保留）",
        (false, false, _) => "已移除容器与网络（本地数据、镜像与安装目录已保留）",
    };
    Ok(summary.to_string())
}

pub async fn local_doctor(install_dir: &str) -> Result<DoctorReport, LocalError> {
    let dir = Path::new(install_dir);
    let compose_file = select_local_compose_file(dir);
    let (_, ps_out, ps_err) =
        run_capture_timeout("docker", &["compose", "-f", compose_file, "ps"], Some(dir), 15).await;
    let combined = format!("{ps_out}\n{ps_err}");
    Ok(DoctorReport {
        install_dir: install_dir.to_string(),
        public_url: String::new(),
        status_output: combined.clone(),
        doctor_output: "本机容器状态已采集".into(),
        raw_redacted: combined,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_windows_local_compose() {
        let sample = r#"services:
  chime-runtime:
    volumes:
      - ./data/runtime:/config
  chime-gateway:
    volumes:
      - ./data/runtime:/runtime_data:rw
      - ./data/app:/app_data:rw
      - /etc/machine-id:/etc/host-machine-id:ro
  chime-init:
    volumes:
      - ./data/runtime:/runtime_data:ro
      - ./data/app:/app_data:rw
volumes:
  chime-uploads:
"#;
        let out = generate_windows_local_compose(sample);
        assert!(out.contains("chime-runtime-data:/config"));
        assert!(out.contains("chime-app-data:/app_data:rw"));
        assert!(out.contains("./.machine-id:/etc/host-machine-id:ro"));
        assert!(!out.contains("/etc/machine-id"));
        assert!(out.contains("\n  chime-runtime-data:\n  chime-app-data:"));
    }

    #[test]
    fn test_select_local_compose_file_fallback() {
        let dir = std::env::temp_dir().join(format!("chime_sel_cmp_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert_eq!(select_local_compose_file(&dir), "docker-compose.yml");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_update_env_gateway_image() {
        let replaced = update_env_gateway_image("WEB_PORT=6088\nCHIME_GATEWAY_IMAGE=chime-gateway:2.6.0\n", "chime-gateway:2.7.0");
        assert!(replaced.contains("CHIME_GATEWAY_IMAGE=chime-gateway:2.7.0\n"));
        assert!(!replaced.contains("chime-gateway:2.6.0"));

        let appended = update_env_gateway_image("WEB_PORT=6088\n", "chime-gateway:2.7.0");
        assert!(appended.contains("CHIME_GATEWAY_IMAGE=chime-gateway:2.7.0\n"));
    }

    #[test]
    fn test_is_chime_owned_image_and_safe_dir() {
        assert!(is_chime_owned_image("chime-gateway:2.7.0"));
        assert!(is_chime_owned_image("chime-runtime:local"));
        assert!(is_chime_owned_image("chime-runtime-base:2.7.0"));
        assert!(!is_chime_owned_image("redis:6.2"));
        assert!(!is_chime_owned_image("nginx:latest"));

        let dir = std::env::temp_dir().join(format!("chime_safe_rm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!is_safe_chime_dir_for_removal(&dir));
        std::fs::write(dir.join(".env"), "WEB_PORT=6088\n").unwrap();
        assert!(is_safe_chime_dir_for_removal(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
