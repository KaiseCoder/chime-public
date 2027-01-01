<script lang="ts">
  import { normalizeArch } from '../lib/validate';
  import type { DeployConfig, ProbeReport } from '../lib/types';

  interface Props {
    probe: ProbeReport;
    config: DeployConfig;
    onReprobe: () => void;
  }

  let { probe, config = $bindable(), onReprobe }: Props = $props();

  let archBadge = $derived(normalizeArch(probe.arch) === 'arm64' ? 'ARM64 (aarch64)' : 'x86_64 (amd64)');
  let lowMem = $derived(probe.memTotalMb > 0 && probe.memTotalMb < 2200);
  let portsBusy = $derived(probe.port80InUse || probe.port443InUse);
</script>

<div class="page-header">
  <h1>第 2 步：环境体检结果</h1>
  <p>已自动检查目标机器的 CPU 架构、内存、Docker 与端口占用情况，避免买错或装错包。</p>
</div>

<div class="radar-grid">
  <div class="radar-card">
    <div class="rc-label">系统与架构</div>
    <div class="rc-val">{probe.osPretty}</div>
    <div class="rc-sub">
      <span class="badge badge-brand">{archBadge}</span>
    </div>
  </div>

  <div class="radar-card">
    <div class="rc-label">Docker 环境</div>
    <div class="rc-val">
      {#if probe.dockerRunning && probe.composeV2}
        <span class="badge badge-ok">已就绪（Compose v2）</span>
      {:else if probe.dockerInstalled}
        <span class="badge badge-warn">已安装但未启动</span>
      {:else}
        <span class="badge badge-warn">未安装（可自动安装）</span>
      {/if}
    </div>
    <div class="rc-sub">
      {#if probe.isRoot}权限：root{:else if probe.hasSudo}权限：支持 sudo{:else}权限：普通用户{/if}
    </div>
  </div>

  <div class="radar-card">
    <div class="rc-label">内存与磁盘余量</div>
    <div class="rc-val">
      {#if probe.memTotalMb > 0}
        {probe.memTotalMb} MB 内存 · {probe.swapTotalMb} MB Swap
      {:else}
        本机 Docker 资源由桌面端托管
      {/if}
    </div>
    <div class="rc-sub">
      {#if probe.diskAvailMb > 0}可用磁盘：{(probe.diskAvailMb / 1024).toFixed(1)} GB{/if}
    </div>
  </div>

  <div class="radar-card">
    <div class="rc-label">端口占用状态</div>
    <div class="rc-val">
      {#if portsBusy}
        <span class="badge badge-warn">80/443 已被占用</span>
      {:else}
        <span class="badge badge-ok">80 / 443 空闲</span>
      {/if}
    </div>
    <div class="rc-sub">
      6088 端口：{probe.port6088InUse ? '已占用（将顺延）' : '空闲'}
    </div>
  </div>
</div>

{#if (probe.isMacos || probe.isWindows) && (!probe.dockerRunning || !probe.composeV2)}
  <div class="alert alert-err">
    <strong>本机 Docker 未就绪：</strong>请先启动 {probe.isMacos ? 'OrbStack / Docker Desktop' : 'Docker Desktop'} 并等待引擎运行完成，然后点击下方「重新体检」。
  </div>
{/if}

{#if probe.sshFingerprint}
  <div class="alert alert-info">
    <strong>SSH 主机指纹：</strong><span class="mono">{probe.sshFingerprint}</span>
  </div>
{/if}

{#if probe.existingInstallDirs.length > 0}
  <div class="alert alert-warn">
    检测到目标机器已有安装目录：<span class="mono">{probe.existingInstallDirs.join('、')}</span>。如需升级老版本，可在左侧切换到「一键升级网关」。
  </div>
{/if}

{#if !probe.isMacos && !probe.isWindows}
  <div class="card">
    <div class="card-title">自动补齐选项</div>
    <div class="toggle-list">
      {#if !probe.dockerRunning || !probe.composeV2}
        <label class="check-row">
          <input type="checkbox" bind:checked={config.autoInstallDocker} />
          <span>未检测到可用 Docker 时，部署阶段自动安装 Docker Engine 与 Compose v2</span>
        </label>
        {#if config.autoInstallDocker}
          <label class="check-row sub">
            <input type="checkbox" bind:checked={config.dockerUseCnMirror} />
            <span>使用国内阿里云镜像源加速安装 Docker（中国大陆云服务器建议勾选）</span>
          </label>
        {/if}
      {/if}
      <label class="check-row">
        <input type="checkbox" bind:checked={config.autoCreateSwap} />
        <span>
          当物理内存低于 2.2 GB 且未开启 Swap 时，自动补齐 2 GB 虚拟内存（/swapfile）
          {#if lowMem}<strong class="tag-rec">推荐开启</strong>{/if}
        </span>
      </label>
    </div>
  </div>
{/if}

<div class="inline-actions">
  <button type="button" class="btn btn-secondary btn-sm" onclick={onReprobe}>重新体检</button>
</div>

<style>
  .radar-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }

  .radar-card {
    background: var(--bg-surface);
    border: 1px solid var(--border-subtle);
    border-radius: var(--radius-md);
    padding: 14px 16px;
  }

  .rc-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-muted);
  }

  .rc-val {
    margin-top: 6px;
    font-size: 14.5px;
    font-weight: 700;
    color: var(--text-primary);
  }

  .rc-sub {
    margin-top: 6px;
    font-size: 12px;
    color: var(--text-secondary);
  }

  .toggle-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .check-row {
    display: flex;
    align-items: center;
    gap: 9px;
    font-size: 13.5px;
    cursor: pointer;
  }

  .check-row.sub {
    padding-left: 22px;
    color: var(--text-secondary);
  }

  .tag-rec {
    margin-left: 6px;
    font-size: 11.5px;
    color: var(--brand-hover);
  }

  .inline-actions {
    display: flex;
    justify-content: flex-start;
  }

  @media (max-width: 720px) {
    .radar-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
