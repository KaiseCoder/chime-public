<script lang="ts">
  import { inspectBundleFile, inspectDebFile, pickLocalFile } from '../lib/bridge';
  import { formatBytes, normalizeArch, validateFilesArch } from '../lib/validate';
  import type { BundleInspection, DebInspection } from '../lib/types';

  interface Props {
    targetArch: string;
    bundle: BundleInspection | null;
    deb: DebInspection | null;
  }

  let { targetArch, bundle = $bindable(), deb = $bindable() }: Props = $props();

  let busyBundle = $state(false);
  let busyDeb = $state(false);
  let fileErr = $state<string | null>(null);

  let expectedArch = $derived(normalizeArch(targetArch) === 'arm64' ? 'arm64' : 'amd64');
  let archMismatch = $derived(validateFilesArch(targetArch, bundle, deb));

  async function chooseBundle() {
    fileErr = null;
    const picked = await pickLocalFile('选择 Chime 全量离线部署包 (.tar.gz)', [
      { name: 'Chime 离线包', extensions: ['gz', 'tgz'] },
    ]);
    if (!picked) return;
    busyBundle = true;
    try {
      bundle = await inspectBundleFile(picked);
    } catch (e) {
      fileErr = String(e);
    } finally {
      busyBundle = false;
    }
  }

  async function chooseDeb() {
    fileErr = null;
    const picked = await pickLocalFile('选择官方 Linux 客户端安装包 (.deb)', [
      { name: 'Debian 安装包', extensions: ['deb'] },
    ]);
    if (!picked) return;
    busyDeb = true;
    try {
      deb = await inspectDebFile(picked);
    } catch (e) {
      fileErr = String(e);
    } finally {
      busyDeb = false;
    }
  }
</script>

<div class="page-header">
  <h1>第 3 步：选择安装包文件</h1>
  <p>
    目标机器架构为 <strong class="mono">{expectedArch}</strong>，请选择同架构的 Chime 全量包与官方 Linux
    <span class="mono">.deb</span> 安装包，助手会自动核对完整性。
  </p>
</div>

<div class="card">
  <div class="card-title">
    <span>1. Chime 离线全量部署包（<span class="mono">Chime-*-linux-{expectedArch}.tar.gz</span>）</span>
    <button type="button" class="btn btn-secondary btn-sm" disabled={busyBundle} onclick={chooseBundle}>
      {busyBundle ? '校验中...' : bundle ? '重新选择' : '选择文件...'}
    </button>
  </div>

  {#if bundle}
    <div class="file-meta">
      <div><strong>文件名：</strong><span class="mono">{bundle.fileName}</span></div>
      <div class="meta-tags">
        <span class="badge badge-brand">版本 {bundle.version}</span>
        <span class="badge badge-brand">架构 {bundle.arch}</span>
        <span class="badge {bundle.kind === 'full' ? 'badge-ok' : 'badge-err'}">
          {bundle.kind === 'full' ? '全量包' : '升级包（不可用于首次安装）'}
        </span>
        {#if bundle.sidecarSha256Matched === true}
          <span class="badge badge-ok">SHA-256 校验通过</span>
        {:else if bundle.sidecarSha256Matched === false}
          <span class="badge badge-err">SHA-256 校验失败，请重新下载</span>
        {:else}
          <span class="badge badge-warn">已计算摘要（{formatBytes(bundle.sizeBytes)}）</span>
        {/if}
      </div>
      <div class="hint mono">SHA-256: {bundle.sha256}</div>
    </div>
  {:else}
    <div class="empty-box">尚未选择离线包。点击右上角「选择文件...」选中已下载的 <span class="mono">.tar.gz</span> 全量包。</div>
  {/if}
</div>

<div class="card">
  <div class="card-title">
    <span>2. 官方 Linux 客户端安装包（<span class="mono">{expectedArch} .deb</span>）</span>
    <button type="button" class="btn btn-secondary btn-sm" disabled={busyDeb} onclick={chooseDeb}>
      {busyDeb ? '解析中...' : deb ? '重新选择' : '选择文件...'}
    </button>
  </div>

  {#if deb}
    <div class="file-meta">
      <div><strong>文件名：</strong><span class="mono">{deb.fileName}</span></div>
      <div class="meta-tags">
        <span class="badge badge-brand">架构 {deb.arch}</span>
        {#if deb.version}<span class="badge badge-ok">版本 {deb.version}</span>{/if}
        <span class="badge badge-brand">{formatBytes(deb.sizeBytes)}</span>
      </div>
      {#if deb.verifiedRemotelyRequired}
        <div class="hint">该 .deb 使用高压缩控制头，上传到服务器后将由容器内 dpkg-deb 做最终架构硬校验。</div>
      {/if}
    </div>
  {:else}
    <div class="empty-box">
      请自行前往官方下载页获取 Linux <strong>{expectedArch}</strong> 版 <span class="mono">.deb</span>（勿选 AppImage 或其他架构）。
    </div>
  {/if}
</div>

{#if fileErr}
  <div class="alert alert-err">{fileErr}</div>
{/if}

{#if archMismatch}
  <div class="alert alert-err">{archMismatch}</div>
{/if}

<style>
  .file-meta {
    display: flex;
    flex-direction: column;
    gap: 8px;
    font-size: 13.5px;
  }

  .meta-tags {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .empty-box {
    padding: 16px;
    border-radius: var(--radius-md);
    border: 1px dashed var(--border-strong);
    background: var(--bg-muted);
    font-size: 13px;
    color: var(--text-secondary);
  }
</style>
