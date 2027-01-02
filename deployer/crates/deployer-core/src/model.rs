use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    RemoteSsh,
    LocalDocker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthKind {
    Password,
    PrivateKey,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_kind: SshAuthKind,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default)]
    pub passphrase: String,
}

impl fmt::Debug for SshTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshTarget")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("auth_kind", &self.auth_kind)
            .field("password", &if self.password.is_empty() { "<empty>" } else { "<redacted>" })
            .field("private_key_path", &self.private_key_path)
            .field("passphrase", &if self.passphrase.is_empty() { "<empty>" } else { "<redacted>" })
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployTarget {
    pub kind: TargetKind,
    pub ssh: Option<SshTarget>,
    #[serde(default = "default_install_dir")]
    pub install_dir: String,
}

fn default_install_dir() -> String {
    "/opt/chime".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyMode {
    AutoCaddy,
    LocalReverseProxy,
    LanDirect,
    DockerProxyNet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleKind {
    Full,
    Upgrade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleInspection {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub sidecar_sha256_path: Option<String>,
    pub sidecar_sha256_matched: Option<bool>,
    pub kind: BundleKind,
    pub version: String,
    pub arch: String,
    pub has_caddy: bool,
    pub has_mac_compose: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebInspection {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub package_name: Option<String>,
    pub version: Option<String>,
    pub arch: String,
    pub verified_remotely_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeReport {
    pub os_name: String,
    pub os_pretty: String,
    pub arch: String,
    pub is_macos: bool,
    pub is_windows: bool,
    pub mem_total_mb: u64,
    pub swap_total_mb: u64,
    pub disk_avail_mb: u64,
    pub docker_installed: bool,
    pub docker_running: bool,
    pub compose_v2: bool,
    pub port_80_in_use: bool,
    pub port_443_in_use: bool,
    pub port_6088_in_use: bool,
    pub is_root: bool,
    pub has_sudo: bool,
    pub lan_ips: Vec<String>,
    pub docker_networks: Vec<String>,
    pub existing_install_dirs: Vec<String>,
    pub ssh_fingerprint: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployConfig {
    pub target: DeployTarget,
    pub bundle_path: String,
    pub deb_path: String,
    pub web_password: String,
    pub public_url: String,
    pub proxy_mode: ProxyMode,
    #[serde(default = "default_bind_port")]
    pub bind_port: u16,
    #[serde(default)]
    pub lan_bind_ip: String,
    #[serde(default = "default_proxy_network")]
    pub proxy_network: String,
    #[serde(default = "default_true")]
    pub auto_install_docker: bool,
    #[serde(default)]
    pub docker_use_cn_mirror: bool,
    #[serde(default = "default_true")]
    pub auto_create_swap: bool,
}

fn default_bind_port() -> u16 {
    6088
}

fn default_proxy_network() -> String {
    "proxy".to_string()
}

fn default_true() -> bool {
    true
}

impl fmt::Debug for DeployConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeployConfig")
            .field("target", &self.target)
            .field("bundle_path", &self.bundle_path)
            .field("deb_path", &self.deb_path)
            .field("web_password", &"<redacted>")
            .field("public_url", &self.public_url)
            .field("proxy_mode", &self.proxy_mode)
            .field("bind_port", &self.bind_port)
            .field("lan_bind_ip", &self.lan_bind_ip)
            .field("proxy_network", &self.proxy_network)
            .field("auto_install_docker", &self.auto_install_docker)
            .field("docker_use_cn_mirror", &self.docker_use_cn_mirror)
            .field("auto_create_swap", &self.auto_create_swap)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetCheckResult {
    pub domain: String,
    pub resolved_ips: Vec<String>,
    pub port_80_open: bool,
    pub port_443_open: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployProgressEvent {
    pub stage: String,
    pub percent: u8,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployLogEvent {
    pub stream: String,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployResult {
    pub success: bool,
    pub install_dir: String,
    pub public_url: String,
    pub proxy_mode: ProxyMode,
    pub bind_port: u16,
    pub gateway_container: String,
    pub runtime_container: String,
    pub proxy_network: String,
    pub init_ready: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InitWatchStatus {
    pub ready: bool,
    pub attempts: u32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub install_dir: String,
    pub public_url: String,
    pub status_output: String,
    pub doctor_output: String,
    pub raw_redacted: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallOptions {
    #[serde(default)]
    pub purge_data: bool,
    #[serde(default)]
    pub remove_images: bool,
    #[serde(default)]
    pub remove_dir: bool,
}
