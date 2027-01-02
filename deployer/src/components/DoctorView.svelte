<script lang="ts">
  import { pickLocalDirectory, runDoctor } from '../lib/bridge';
  import type { DeployTarget, DoctorReport } from '../lib/types';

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
    const picked = await pickLocalDirectory('选择 Chime 安装目录');
    if (picked) installDir = picked;
  }
  let loading = $state(false);
  let report = $state<DoctorReport | null>(null);
  let err = $state<string | null>(null);
  let copied = $state(false);

  async function runCheck() {
    err = null;
    loading = true;
    try {
      report = await runDoctor(target, installDir);
    } catch (e) {
      err = String(e);
    } finally {
      loading = false;
    }
  }

  async function copyReport() {
    if (!report) return;
    await navigator.clipboard.writeText(report.rawRedacted);
    copied = true;
    setTimeout(() => (copied = false), 2000);
  }
</script>

<div class="page-header">
  <h1>一键诊断与状态</h1>
  <p>远程或本机执行状态与健康检查，输出自动脱敏密码与敏感 Token，方便直接发给作者排查。</p>
</div>

<div class="card">
  <div class="field" style="margin-bottom: 12px;">
    <label>诊断目标</label>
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
        <label for="doc-host">服务器 IP（远程 SSH）</label>
        <input id="doc-host" class="input" value={target.ssh?.host ?? ''} oninput={(e) => { if (target.ssh) target.ssh.host = e.currentTarget.value; }} placeholder="123.45.67.89" />
      </div>
      <div class="field">
        <label for="doc-port">SSH 端口</label>
        <input id="doc-port" class="input" type="number" min="1" max="65535" value={target.ssh?.port ?? 22} oninput={(e) => { if (target.ssh) target.ssh.port = Number(e.currentTarget.value) || 22; }} />
      </div>
      <div class="field">
        <label for="doc-user">SSH 用户名</label>
        <input id="doc-user" class="input" value={target.ssh?.username ?? 'root'} oninput={(e) => { if (target.ssh) target.ssh.username = e.currentTarget.value; }} />
      </div>
      <div class="field">
        <label for="doc-pass">SSH 密码</label>
        <input id="doc-pass" class="input" type="password" value={target.ssh?.password ?? ''} oninput={(e) => { if (target.ssh) target.ssh.password = e.currentTarget.value; }} />
      </div>
    {/if}
    <div class="field {target.kind === 'local_docker' ? 'full' : ''}">
      <label for="doc-dir">Chime 安装目录</label>
      <div style="display: flex; gap: 8px;">
        <input id="doc-dir" class="input mono" bind:value={installDir} placeholder={target.kind === 'local_docker' ? '例如 C:\\Users\\你的用户名\\Chime\\Chime-2.7.0' : '/opt/chime/Chime-2.7.0'} />
        {#if target.kind === 'local_docker'}
          <button type="button" class="btn btn-secondary" onclick={browseDir}>浏览目录...</button>
        {/if}
      </div>
    </div>
  </div>
  <div style="margin-top: 14px; display: flex; justify-content: flex-end;">
    <button type="button" class="btn btn-primary" disabled={loading} onclick={runCheck}>
      {loading ? '正在采集诊断信息...' : '运行一键诊断'}
    </button>
  </div>
</div>

{#if err}<div class="alert alert-err">{err}</div>{/if}

{#if report}
  <div class="card">
    <div class="card-title">
      <span>脱敏诊断报告</span>
      <button type="button" class="btn btn-secondary btn-sm" onclick={copyReport}>
        {copied ? '已复制 ✓' : '一键复制报告'}
      </button>
    </div>
    <pre class="doc-box mono">{report.rawRedacted}</pre>
  </div>
{/if}

<style>
  .doc-box {
    margin: 0;
    padding: 12px;
    max-height: 280px;
    overflow: auto;
    border-radius: var(--radius-sm);
    background: #0f1d21;
    color: #d7e7eb;
    font-size: 12px;
    line-height: 1.5;
    white-space: pre-wrap;
  }
</style>
