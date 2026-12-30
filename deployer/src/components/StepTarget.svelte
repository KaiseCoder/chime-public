<script lang="ts">
  import { pickLocalFile } from '../lib/bridge';
  import type { DeployTarget, SshAuthKind } from '../lib/types';

  interface Props {
    target: DeployTarget;
    probing: boolean;
    error: string | null;
    onTestConnect: () => void;
  }

  let { target = $bindable(), probing, error, onTestConnect }: Props = $props();

  function setKind(kind: 'remote_ssh' | 'local_docker') {
    target.kind = kind;
    if (kind === 'remote_ssh') {
      if (!target.ssh) {
        target.ssh = {
          host: '',
          port: 22,
          username: 'root',
          authKind: 'password',
          password: '',
          privateKeyPath: '',
          passphrase: '',
        };
      }
      if (!target.installDir || target.installDir === '~/Chime') {
        target.installDir = '/opt/chime';
      }
    } else if (target.installDir === '/opt/chime') {
      target.installDir = '';
    }
  }

  function setAuthKind(authKind: SshAuthKind) {
    if (target.ssh) target.ssh.authKind = authKind;
  }

  async function browseKey() {
    const picked = await pickLocalFile('选择 SSH 私钥文件', [{ name: 'SSH Key', extensions: ['pem', 'key', 'ppk', '*'] }]);
    if (picked && target.ssh) {
      target.ssh.privateKeyPath = picked;
    }
  }
</script>

<div class="page-header">
  <h1>第 1 步：选择部署目标</h1>
  <p>推荐部署在 24 小时开机的云服务器或 NAS（远程 SSH），手机锁屏推送可全天候稳定送达。</p>
</div>

<div class="target-cards">
  <button
    type="button"
    class="target-card"
    class:selected={target.kind === 'remote_ssh'}
    onclick={() => setKind('remote_ssh')}
  >
    <div class="tc-head">
      <span class="tc-title">远程云服务器 / NAS（SSH）</span>
      <span class="badge badge-brand">推荐 · 24h 在线</span>
    </div>
    <p class="tc-desc">通过 SSH 自动上传离线包并完成 Docker 安装、反代与 HTTPS 配置，不依赖本地终端工具。</p>
  </button>

  <button
    type="button"
    class="target-card"
    class:selected={target.kind === 'local_docker'}
    onclick={() => setKind('local_docker')}
  >
    <div class="tc-head">
      <span class="tc-title">当前本机（Mac / Windows）</span>
      <span class="badge badge-warn">需本机已装 Docker</span>
    </div>
    <p class="tc-desc">适合在常开机的 Mac Mini（OrbStack）或 Windows Docker Desktop 上运行，休眠会暂停服务。</p>
  </button>
</div>

{#if target.kind === 'remote_ssh' && target.ssh}
  <div class="card">
    <div class="card-title">
      <span>SSH 服务器连接信息</span>
      <span class="hint">凭据仅在内存中用于本次连接</span>
    </div>
    <div class="field-grid">
      <div class="field">
        <label for="ssh-host">服务器公网 IP / 内网 IP</label>
        <input id="ssh-host" class="input" bind:value={target.ssh.host} placeholder="例如 123.45.67.89" />
      </div>
      <div class="field">
        <label for="ssh-port">SSH 端口</label>
        <input id="ssh-port" class="input" type="number" min="1" max="65535" bind:value={target.ssh.port} />
      </div>
      <div class="field">
        <label for="ssh-user">登录用户名</label>
        <input id="ssh-user" class="input" bind:value={target.ssh.username} placeholder="root 或 ubuntu" />
      </div>
      <div class="field">
        <label for="install-dir">远程安装目录</label>
        <input id="install-dir" class="input mono" bind:value={target.installDir} placeholder="/opt/chime" />
      </div>

      <div class="field full">
        <label>认证方式</label>
        <div class="seg-row">
          <button
            type="button"
            class="seg-btn"
            class:active={target.ssh.authKind === 'password'}
            onclick={() => setAuthKind('password')}
          >
            密码登录
          </button>
          <button
            type="button"
            class="seg-btn"
            class:active={target.ssh.authKind === 'private_key'}
            onclick={() => setAuthKind('private_key')}
          >
            SSH 私钥文件
          </button>
        </div>
      </div>

      {#if target.ssh.authKind === 'password'}
        <div class="field full">
          <label for="ssh-pass">SSH 登录密码</label>
          <input
            id="ssh-pass"
            class="input"
            type="password"
            bind:value={target.ssh.password}
            placeholder="输入服务器密码（不会保存）"
          />
        </div>
      {:else}
        <div class="field full">
          <label for="ssh-key">私钥文件路径</label>
          <div class="inline-pick">
            <input id="ssh-key" class="input mono" bind:value={target.ssh.privateKeyPath} placeholder="选择 ~/.ssh/id_ed25519 或 .pem 文件" />
            <button type="button" class="btn btn-secondary" onclick={browseKey}>浏览...</button>
          </div>
        </div>
        <div class="field full">
          <label for="ssh-keypass">私钥口令（如无请留空）</label>
          <input id="ssh-keypass" class="input" type="password" bind:value={target.ssh.passphrase} />
        </div>
      {/if}
    </div>
  </div>
{:else}
  <div class="card">
    <div class="card-title">本机 Docker 部署目录</div>
    <div class="field">
      <label for="local-dir">安装目录（留空默认用户目录下的 Chime 文件夹）</label>
      <input id="local-dir" class="input mono" bind:value={target.installDir} placeholder="留空自动使用 ~/Chime 或 %USERPROFILE%\Chime" />
      <span class="hint">Mac 用户建议先启动 OrbStack 或 Docker Desktop；Windows 用户建议先启动 Docker Desktop。</span>
    </div>
  </div>
{/if}

{#if error}
  <div class="alert alert-err">{error}</div>
{/if}

<div class="action-inline">
  <button type="button" class="btn btn-primary" disabled={probing} onclick={onTestConnect}>
    {probing ? '正在连接并体检环境...' : '连接并体检环境 →'}
  </button>
</div>

<style>
  .target-cards {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }

  .target-card {
    text-align: left;
    padding: 16px 18px;
    border-radius: var(--radius-lg);
    border: 2px solid var(--border-subtle);
    background: var(--bg-surface);
    cursor: pointer;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }

  .target-card.selected {
    border-color: var(--brand);
    box-shadow: 0 0 0 3px rgba(20, 150, 155, 0.12);
  }

  .tc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .tc-title {
    font-size: 14.5px;
    font-weight: 700;
    color: var(--text-primary);
  }

  .tc-desc {
    margin: 8px 0 0;
    font-size: 12.5px;
    line-height: 1.5;
    color: var(--text-secondary);
  }

  .seg-row {
    display: inline-flex;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    overflow: hidden;
    width: fit-content;
  }

  .seg-btn {
    border: none;
    background: #fff;
    padding: 7px 14px;
    font-size: 13px;
    font-weight: 600;
    color: var(--text-secondary);
    cursor: pointer;
  }

  .seg-btn.active {
    background: var(--brand-soft);
    color: var(--brand-hover);
  }

  .inline-pick {
    display: flex;
    gap: 8px;
  }

  .action-inline {
    display: flex;
    justify-content: flex-end;
  }

  @media (max-width: 720px) {
    .target-cards {
      grid-template-columns: 1fr;
    }
  }
</style>
