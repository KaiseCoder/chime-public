use crate::model::SshAuthKind;
use crate::SshTarget;
use russh::client::{self, Handle};
use russh::keys::{key::PrivateKeyWithHashAlg, load_secret_key, HashAlg, PublicKey};
use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH 连接失败：{0}")]
    Connect(String),
    #[error("SSH 认证失败，请检查用户名、密码或私钥口令")]
    AuthFailed,
    #[error("读取私钥文件失败：{0}")]
    KeyLoad(String),
    #[error("SFTP 上传失败：{0}")]
    Sftp(String),
    #[error("远程命令执行失败（退出码 {code}）：{message}")]
    CommandFailed { code: u32, message: String },
    #[error("本地文件读取失败：{0}")]
    Io(#[from] std::io::Error),
}

struct ClientHandler {
    fingerprint: Arc<Mutex<Option<String>>>,
}

#[async_trait::async_trait]
impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let fp = server_public_key.fingerprint(HashAlg::Sha256).to_string();
        if let Ok(mut guard) = self.fingerprint.lock() {
            *guard = Some(fp);
        }
        Ok(true)
    }
}

pub struct SshClient {
    handle: Handle<ClientHandler>,
    pub fingerprint: Option<String>,
}

impl SshClient {
    pub async fn connect(target: &SshTarget) -> Result<Self, SshError> {
        let fp_slot = Arc::new(Mutex::new(None));
        let handler = ClientHandler {
            fingerprint: fp_slot.clone(),
        };
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(600)),
            keepalive_interval: Some(Duration::from_secs(15)),
            ..Default::default()
        });

        let addr = format!("{}:{}", target.host.trim(), target.port);
        let mut handle = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, addr, handler),
        )
        .await
        .map_err(|_| SshError::Connect("连接超时（15 秒），请检查服务器 IP、端口或安全组是否放行 22 端口".into()))?
        .map_err(|e| SshError::Connect(e.to_string()))?;

        let auth_res = match target.auth_kind {
            SshAuthKind::Password => handle
                .authenticate_password(target.username.trim(), &target.password)
                .await
                .map_err(|e| SshError::Connect(e.to_string()))?,
            SshAuthKind::PrivateKey => {
                let pass = if target.passphrase.is_empty() {
                    None
                } else {
                    Some(target.passphrase.as_str())
                };
                let key = load_secret_key(target.private_key_path.trim(), pass)
                    .map_err(|e| SshError::KeyLoad(e.to_string()))?;
                let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), None)
                    .map_err(|e| SshError::KeyLoad(e.to_string()))?;
                handle
                    .authenticate_publickey(target.username.trim(), key_with_alg)
                    .await
                    .map_err(|e| SshError::Connect(e.to_string()))?
            }
        };

        if !auth_res {
            return Err(SshError::AuthFailed);
        }

        let fingerprint = fp_slot.lock().ok().and_then(|g| g.clone());
        Ok(Self {
            handle,
            fingerprint,
        })
    }

    pub async fn upload_file<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        mut on_progress: F,
    ) -> Result<(), SshError>
    where
        F: FnMut(u64, u64) + Send,
    {
        let mut local_file = tokio::fs::File::open(local_path).await?;
        let total = local_file.metadata().await?.len();

        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;

        let mut remote_file = sftp
            .create(remote_path)
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;

        let mut buf = vec![0u8; 64 * 1024];
        let mut sent = 0u64;
        let mut last_reported = 0u64;
        loop {
            let n = local_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            remote_file
                .write_all(&buf[..n])
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;
            sent += n as u64;
            if sent == total || sent - last_reported >= 512 * 1024 {
                last_reported = sent;
                on_progress(sent, total);
            }
        }
        remote_file
            .flush()
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        let _ = remote_file.shutdown().await;
        let _ = sftp.close().await;
        Ok(())
    }

    pub async fn upload_bytes(&self, remote_path: &str, data: &[u8]) -> Result<(), SshError> {
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        let mut remote_file = sftp
            .create(remote_path)
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        remote_file
            .write_all(data)
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        remote_file
            .flush()
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        let _ = remote_file.shutdown().await;
        let _ = sftp.close().await;
        Ok(())
    }

    pub async fn exec_capture(&self, command: &str) -> Result<(u32, String, String), SshError> {
        let mut out = String::new();
        let mut err = String::new();
        let code = self
            .exec_streaming(command, |stream, line| {
                if stream == "stderr" {
                    err.push_str(line);
                    err.push('\n');
                } else {
                    out.push_str(line);
                    out.push('\n');
                }
            })
            .await?;
        Ok((code, out, err))
    }

    pub async fn exec_streaming<F>(&self, command: &str, mut on_line: F) -> Result<u32, SshError>
    where
        F: FnMut(&str, &str) + Send,
    {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Connect(e.to_string()))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| SshError::Connect(e.to_string()))?;

        let mut exit_code: Option<u32> = None;
        let mut out_buf = String::new();
        let mut err_buf = String::new();

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    out_buf.push_str(&String::from_utf8_lossy(&data));
                    while let Some(idx) = out_buf.find('\n') {
                        let line = out_buf[..idx].trim_end_matches('\r').to_string();
                        out_buf.drain(..=idx);
                        on_line("stdout", &line);
                    }
                }
                ChannelMsg::ExtendedData { data, ext } if ext == 1 => {
                    err_buf.push_str(&String::from_utf8_lossy(&data));
                    while let Some(idx) = err_buf.find('\n') {
                        let line = err_buf[..idx].trim_end_matches('\r').to_string();
                        err_buf.drain(..=idx);
                        on_line("stderr", &line);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = Some(exit_status);
                }
                ChannelMsg::Eof => {}
                _ => {}
            }
        }

        if !out_buf.trim().is_empty() {
            on_line("stdout", out_buf.trim_end_matches('\r'));
        }
        if !err_buf.trim().is_empty() {
            on_line("stderr", err_buf.trim_end_matches('\r'));
        }

        Ok(exit_code.unwrap_or(0))
    }
}
