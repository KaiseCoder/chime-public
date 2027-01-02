<script lang="ts">
  import { inspectBundleFile, pickLocalDirectory, pickLocalFile, startUpgrade } from '../lib/bridge';
  import type { BundleInspection, DeployLogEvent, DeployProgressEvent, DeployTarget } from '../lib/types';

  interface Props {
    target: DeployTarget;
    defaultInstallDir?: string;
  }

  let { target = $bindable(), defaultInstallDir = '' }: Props = $props();

  let installDir = $state(defaultInstallDir || '/opt/chime/Chime-2.7.0');

  $effect(() => {
    if (defaultInstallDir && (installDir === '/opt/chime/Chime-2.7.0' || !installDir)) {
      installDir = defaultInstallDir;
    }
  });

  async function browseDir() {
    const picked = await pickLocalDirectory('选择原 Chime 安装目录');
    if (picked) installDir = picked;
  }
  let bundle = $state<BundleInspection | null>(null);
  let upgrading = $state(false);
  let progress = $state<DeployProgressEvent>({ stage: 'idle', percent: 0, message: '等待开始升级' });
  let logs = $state<DeployLogEvent[]>([]);
  let msg = $state<string | null>(null);
  let err = $state<string | null>(null);

  async function chooseUpgradePkg() {
    err = null;
    const picked = await pickLocalFile('选择 Chime 升级包或全量包 (.tar.gz)', [
      { name: 'Chime 部署包', extensions: ['gz', 'tgz'] },
    ]);
    if (!picked) return;
    try {
      bundle = await inspectBundleFile(picked);
    } catch (e) {
      err = String(e);
    }
  }

  async function runUpgradeFlow() {
    if (!bundle) return;
    err = null;
    msg = null;
    logs = [];
    upgrading = true;
    try {
      msg = await startUpgrade(
        target,
        installDir,
        bundle.path,
        (ev) => (progress = ev),
        (l) => (logs = [...logs.slice(-150), l]),
      );
    } catch (e) {
      err = String(e);
    } finally {
      upgrading = false;
    }
  }
</script>

<div class="page-header">
  <h1>一键无感升级网关</h1>
  <p>保留现有聊天数据、账号登录状态、密码与授权配置，仅平滑升级 Chime 网关镜像。</p>
</div>

<div class="card">
  <div class="field" style="margin-bottom: 12px;">
    <label>升级目标</label>
    <div style="display: flex; gap: 8px; flex-wrap: wrap;">
      <button
        type="button"
        class="btn btn-sm {target.kind === 'remote_ssh' ? 'btn-primary' : 'btn-secondary'}"
        onclick={() => (target.kind = 'remote_ssh')}
      >
        远程服务器 / NAS（SSH）
      </button>
      <button
        type="button"
        class="btn btn-sm {target.kind === 'local_docker' ? 'btn-primary' : 'btn-secondary'}"
        onclick={() => (target.kind = 'local_docker')}
      >
        当前本机（Docker）
      </button>
    </div>
  </div>
  <div class="field-grid">
    {#if target.kind === 'remote_ssh'}
      <div class="field">
        <label for="upg-host">服务器 IP（远程 SSH）</label>
        <input id="upg-host" class="input" value={target.ssh?.host ?? ''} oninput={(e) => { if (target.ssh) target.ssh.host = e.currentTarget.value; }} placeholder="123.45.67.89" />
      </div>
      <div class="field">
        <label for="upg-port">SSH 端口</label>
        <input id="upg-port" class="input" type="number" min="1" max="65535" value={target.ssh?.port ?? 22} oninput={(e) => { if (target.ssh) target.ssh.port = Number(e.currentTarget.value) || 22; }} />
      </div>
      <div class="field">
        <label for="upg-user">SSH 用户名</label>
        <input id="upg-user" class="input" value={target.ssh?.username ?? 'root'} oninput={(e) => { if (target.ssh) target.ssh.username = e.currentTarget.value; }} />
      </div>
      <div class="field">
        <label for="upg-pass">SSH 密码</label>
        <input id="upg-pass" class="input" type="password" value={target.ssh?.password ?? ''} oninput={(e) => { if (target.ssh) target.ssh.password = e.currentTarget.value; }} placeholder="输入密码（仅本次使用）" />
      </div>
    {/if}
    <div class="field {target.kind === 'local_docker' ? 'full' : ''}">
      <label for="upg-dir">原 Chime 安装目录</label>
      <div style="display: flex; gap: 8px;">
        <input id="upg-dir" class="input mono" bind:value={installDir} placeholder={target.kind === 'local_docker' ? '例如 C:\\Users\\你的用户名\\Chime\\Chime-2.7.0' : '/opt/chime/Chime-2.7.0'} />
        {#if target.kind === 'local_docker'}
          <button type="button" class="btn btn-secondary" onclick={browseDir}>浏览目录...</button>
        {/if}
      </div>
    </div>
  </div>
</div>

<div class="card">
  <div class="card-title">
    <span>选择新版升级包（Chime-upgrade-*.tar.gz 或全量包）</span>
    <button type="button" class="btn btn-secondary btn-sm" onclick={chooseUpgradePkg}>选择文件...</button>
  </div>
  {#if bundle}
    <div class="hint mono">{bundle.fileName} · 版本 {bundle.version} · 架构 {bundle.arch}</div>
  {:else}
    <div class="hint">尚未选择升级压缩包。</div>
  {/if}
</div>

{#if upgrading || progress.percent > 0}
  <div class="card">
    <div class="card-title">
      <span>{progress.message}</span>
      <span>{progress.percent}%</span>
    </div>
    {#if logs.length > 0}
      <pre class="mini-log mono">{logs.map((l) => l.line).join('\n')}</pre>
    {/if}
  </div>
{/if}

{#if msg}<div class="alert alert-ok">{msg}</div>{/if}
{#if err}<div class="alert alert-err">{err}</div>{/if}

<div style="display:flex; justify-content:flex-end;">
  <button type="button" class="btn btn-primary" disabled={upgrading || !bundle} onclick={runUpgradeFlow}>
    {upgrading ? '升级执行中...' : '开始无感升级'}
  </button>
</div>

<style>
  .mini-log {
    margin: 0;
    padding: 10px;
    max-height: 180px;
    overflow: auto;
    border-radius: var(--radius-sm);
    background: #0f1d21;
    color: #d7e7eb;
    font-size: 12px;
  }
</style>
