<script lang="ts">
  import { pickLocalDirectory, startUninstall } from '../lib/bridge';
  import type { DeployLogEvent, DeployProgressEvent, DeployTarget, UninstallOptions } from '../lib/types';

  interface Props {
    target: DeployTarget;
    defaultInstallDir?: string;
  }

  let { target = $bindable(), defaultInstallDir = '' }: Props = $props();

  let installDir = $state(defaultInstallDir || '/opt/chime/Chime-2.7.0');
  let options = $state<UninstallOptions>({
    purgeData: false,
    removeImages: false,
    removeDir: false,
  });
  let ackBasic = $state(false);
  let confirmPhrase = $state('');
  let running = $state(false);
  let progress = $state<DeployProgressEvent>({ stage: 'idle', percent: 0, message: '等待确认清理选项' });
  let logs = $state<DeployLogEvent[]>([]);
  let msg = $state<string | null>(null);
  let err = $state<string | null>(null);

  $effect(() => {
    if (defaultInstallDir && (installDir === '/opt/chime/Chime-2.7.0' || !installDir)) {
      installDir = defaultInstallDir;
    }
  });

  function toggleRemoveDir(checked: boolean) {
    options.removeDir = checked;
    if (checked) {
      options.purgeData = true;
    }
  }

  let needsPhrase = $derived(options.purgeData || options.removeDir);
  let canExecute = $derived(
    !running &&
      Boolean(installDir.trim()) &&
      (needsPhrase ? confirmPhrase.trim() === 'UNINSTALL' : ackBasic),
  );

  async function browseDir() {
    const picked = await pickLocalDirectory('选择 Chime 安装目录');
    if (picked) installDir = picked;
  }

  async function runUninstallFlow() {
    if (!canExecute) return;
    err = null;
    msg = null;
    logs = [];
    running = true;
    try {
      msg = await startUninstall(
        target,
        installDir.trim(),
        options,
        (ev) => (progress = ev),
        (l) => (logs = [...logs.slice(-150), l]),
      );
      ackBasic = false;
      confirmPhrase = '';
    } catch (e) {
      err = String(e);
    } finally {
      running = false;
    }
  }
</script>

<div class="page-header">
  <h1>一键卸载与清理</h1>
  <p>按需移除 Chime 容器、内部网络、Docker 数据卷、离线镜像或安装目录（卸载部署助手软件本身不会自动删除服务）。</p>
</div>

<div class="card">
  <div class="field" style="margin-bottom: 12px;">
    <label for="uninst-kind">清理目标</label>
    <div id="uninst-kind" style="display: flex; gap: 8px; flex-wrap: wrap;">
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
        <label for="uninst-host">服务器 IP（远程 SSH）</label>
        <input id="uninst-host" class="input" value={target.ssh?.host ?? ''} oninput={(e) => { if (target.ssh) target.ssh.host = e.currentTarget.value; }} placeholder="123.45.67.89" />
      </div>
      <div class="field">
        <label for="uninst-port">SSH 端口</label>
        <input id="uninst-port" class="input" type="number" min="1" max="65535" value={target.ssh?.port ?? 22} oninput={(e) => { if (target.ssh) target.ssh.port = Number(e.currentTarget.value) || 22; }} />
      </div>
      <div class="field">
        <label for="uninst-user">SSH 用户名</label>
        <input id="uninst-user" class="input" value={target.ssh?.username ?? 'root'} oninput={(e) => { if (target.ssh) target.ssh.username = e.currentTarget.value; }} />
      </div>
      <div class="field">
        <label for="uninst-pass">SSH 密码</label>
        <input id="uninst-pass" class="input" type="password" value={target.ssh?.password ?? ''} oninput={(e) => { if (target.ssh) target.ssh.password = e.currentTarget.value; }} placeholder="输入密码（仅本次使用）" />
      </div>
    {/if}
    <div class="field {target.kind === 'local_docker' ? 'full' : ''}">
      <label for="uninst-dir">Chime 安装目录</label>
      <div style="display: flex; gap: 8px;">
        <input id="uninst-dir" class="input mono" bind:value={installDir} placeholder={target.kind === 'local_docker' ? '例如 D:\\Chime-temp\\Chime-2.7.0' : '/opt/chime/Chime-2.7.0'} />
        {#if target.kind === 'local_docker'}
          <button type="button" class="btn btn-secondary" onclick={browseDir}>浏览目录...</button>
        {/if}
      </div>
    </div>
  </div>
</div>

<div class="card">
  <div class="card-title"><span>选择清理范围</span></div>
  <div class="opt-list">
    <label class="opt-row disabled">
      <input type="checkbox" checked disabled />
      <span><strong>停止并移除 Chime 容器与内部网络</strong>（必选，不影响其他 Docker 服务）</span>
    </label>

    <label class="opt-row">
      <input type="checkbox" bind:checked={options.purgeData} disabled={options.removeDir} />
      <span><strong>清空聊天数据、登录态与配置</strong>（删除 Docker 数据卷 / <span class="mono">data/</span> 与 <span class="mono">.env</span>，<span class="danger-txt">不可恢复</span>）</span>
    </label>

    <label class="opt-row">
      <input type="checkbox" bind:checked={options.removeImages} />
      <span><strong>删除 Chime 相关 Docker 镜像</strong>（<span class="mono">chime-runtime</span> / <span class="mono">chime-runtime-base</span> / <span class="mono">chime-gateway</span>，释放约 1.2–1.5 GB 空间）</span>
    </label>

    <label class="opt-row">
      <input type="checkbox" checked={options.removeDir} onchange={(e) => toggleRemoveDir(e.currentTarget.checked)} />
      <span><strong>彻底删除安装目录</strong>（将同步清空数据并删除 <span class="mono">{installDir || '目标目录'}</span>，<span class="danger-txt">不可恢复</span>）</span>
    </label>
  </div>

  <div class="confirm-box">
    {#if needsPhrase}
      <label for="uninst-phrase" class="danger-txt" style="font-weight: 600;">
        高危操作确认：已勾选清空数据或删除目录，请输入 <span class="mono">UNINSTALL</span> 后再执行
      </label>
      <input id="uninst-phrase" class="input mono" bind:value={confirmPhrase} placeholder="输入 UNINSTALL" />
    {:else}
      <label class="opt-row">
        <input type="checkbox" bind:checked={ackBasic} />
        <span>我已确认移除目标目录的 Chime 容器（本地数据与配置将保留）</span>
      </label>
    {/if}
  </div>
</div>

{#if running || progress.percent > 0}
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
  <button type="button" class="btn btn-danger" disabled={!canExecute} onclick={runUninstallFlow}>
    {running ? '正在卸载与清理...' : '执行卸载与清理'}
  </button>
</div>

<style>
  .opt-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .opt-row {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    font-size: 13.5px;
    line-height: 1.45;
    cursor: pointer;
  }

  .opt-row.disabled {
    opacity: 0.78;
    cursor: default;
  }

  .danger-txt {
    color: var(--err);
  }

  .confirm-box {
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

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

  .btn-danger {
    background: #c63636;
    color: #fff;
    border: none;
  }

  .btn-danger:hover:not(:disabled) {
    background: #a92a2a;
  }

  .btn-danger:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
</style>
