<script lang="ts">
  import { openExternalUrl, pollInitOnce } from '../lib/bridge';
  import { createInitPoller, type InitPoller } from '../lib/initPoller';
  import { buildProxyGuides } from '../lib/proxyGuides';
  import type { DeployLogEvent, DeployProgressEvent, DeployResult, DeployTarget, InitWatchStatus } from '../lib/types';

  interface Props {
    target: DeployTarget;
    deploying: boolean;
    progress: DeployProgressEvent;
    logs: DeployLogEvent[];
    result: DeployResult | null;
    error: string | null;
    onRetry: () => void;
  }

  let { target, deploying, progress, logs, result, error, onRetry }: Props = $props();

  let showLogs = $state(false);
  let initStatus = $state<InitWatchStatus | null>(null);
  let activePoller: InitPoller | null = null;

  let guides = $derived(
    result
      ? buildProxyGuides(
          result.proxyMode,
          result.publicUrl,
          result.bindPort,
          result.gatewayContainer,
          result.proxyNetwork,
        )
      : [],
  );

  $effect(() => {
    const ok = Boolean(result?.success);
    const installDir = result?.installDir ?? '';
    if (!ok || !installDir) {
      activePoller = null;
      return;
    }

    initStatus = null;
    const poller = createInitPoller({
      intervalMs: 6000,
      maxAttempts: 300,
      poll: (attempt) => pollInitOnce(target, installDir, attempt),
      onUpdate: (st) => {
        initStatus = st;
      },
    });
    activePoller = poller;
    poller.start();

    return () => {
      poller.stop();
      if (activePoller === poller) {
        activePoller = null;
      }
    };
  });

  function checkInitNow() {
    activePoller?.triggerNow();
  }

  async function openBrowser() {
    if (!result) return;
    await openExternalUrl(result.publicUrl);
  }

  async function copyText(text: string) {
    await navigator.clipboard.writeText(text);
  }
</script>

<div class="page-header">
  <h1>第 5 步：执行部署与扫码初始化</h1>
  <p>部署过程中请勿关闭窗口。服务就绪后在浏览器扫码登录，助手会自动完成首次离线初始化。</p>
</div>

<div class="card">
  <div class="prog-head">
    <div>
      <div class="prog-msg">{progress.message}</div>
      <div class="hint">当前阶段：{progress.stage}</div>
    </div>
    <div class="prog-pct">{progress.percent}%</div>
  </div>
  <div class="prog-track">
    <div class="prog-fill" style="width: {progress.percent}%"></div>
  </div>

  <div class="log-toggle-row">
    <button type="button" class="btn btn-secondary btn-sm" onclick={() => (showLogs = !showLogs)}>
      {showLogs ? '收起详细日志' : `展开详细日志（${logs.length} 行）`}
    </button>
    {#if deploying}
      <span class="badge badge-brand">部署执行中...</span>
    {/if}
  </div>

  {#if showLogs}
    <pre class="log-box mono">{logs.map((l) => l.line).join('\n') || '暂无日志输出...'}</pre>
  {/if}
</div>

{#if error}
  <div class="alert alert-err">
    <div><strong>部署中断：</strong>{error}</div>
    <div style="margin-top: 10px;">
      <button type="button" class="btn btn-secondary btn-sm" onclick={onRetry}>重新部署</button>
    </div>
  </div>
{/if}

{#if result && result.success}
  <div class="card">
    <div class="card-title">
      <span>下一步：打开网页扫码并完成初始化</span>
      {#if initStatus?.ready}
        <span class="badge badge-ok">初始化已完成</span>
      {:else}
        <span class="badge badge-brand">正在等待扫码...</span>
      {/if}
    </div>

    <div class="launch-row">
      <div class="url-box mono">{result.publicUrl}</div>
      <button type="button" class="btn btn-primary" onclick={openBrowser}>打开浏览器去扫码</button>
    </div>

    <div class="init-status-box">
      {#if initStatus?.ready}
        <div class="alert alert-ok">
          {initStatus.message}（安装目录：<span class="mono">{result.installDir}</span>）
        </div>
      {:else}
        <div class="alert alert-info">
          <div>
            {initStatus ? initStatus.message : '请点击上方按钮打开网页，进入「桌面与扫码」完成手机扫码并进入主界面，助手每 6 秒自动检测一次并在就绪后完成离线初始化。'}
          </div>
          <div style="margin-top: 8px; display: flex; align-items: center; justify-content: space-between; gap: 8px;">
            <span class="hint">已自动检测次数：{initStatus?.attempts ?? 0}</span>
            <button type="button" class="btn btn-secondary btn-sm" onclick={checkInitNow}>
              立即检测一次
            </button>
          </div>
        </div>
      {/if}
    </div>
  </div>

  {#each guides as card}
    <div class="card">
      <div class="card-title">{card.title}</div>
      <p class="hint" style="margin: 0 0 10px;">{card.summary}</p>
      {#if card.items.length > 0}
        <div class="guide-items">
          {#each card.items as item}
            <div class="guide-row">
              <span class="guide-k">{item.label}</span>
              <span class="guide-v mono">{item.value}</span>
            </div>
          {/each}
        </div>
      {/if}
      {#if card.nginxSnippet}
        <pre class="log-box mono" style="margin-top: 10px;">{card.nginxSnippet}</pre>
        <div style="margin-top: 8px;">
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => copyText(card.nginxSnippet!)}>
            复制 Nginx 配置
          </button>
        </div>
      {/if}
    </div>
  {/each}
{/if}

<style>
  .prog-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .prog-msg {
    font-size: 14.5px;
    font-weight: 700;
  }

  .prog-pct {
    font-size: 20px;
    font-weight: 800;
    color: var(--brand);
  }

  .prog-track {
    margin-top: 12px;
    height: 10px;
    border-radius: 999px;
    background: #e4edf0;
    overflow: hidden;
  }

  .prog-fill {
    height: 100%;
    border-radius: 999px;
    background: linear-gradient(90deg, #1ba8a6, #14969b);
    transition: width 0.25s ease;
  }

  .log-toggle-row {
    margin-top: 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .log-box {
    margin: 12px 0 0;
    padding: 12px;
    max-height: 220px;
    overflow: auto;
    border-radius: var(--radius-sm);
    background: #0f1d21;
    color: #d7e7eb;
    font-size: 12px;
    line-height: 1.5;
    white-space: pre-wrap;
    word-break: break-all;
  }

  .launch-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .url-box {
    flex: 1;
    padding: 9px 12px;
    border-radius: var(--radius-sm);
    background: var(--bg-muted);
    border: 1px solid var(--border-subtle);
    font-size: 13.5px;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .init-status-box {
    margin-top: 12px;
  }

  .guide-items {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .guide-row {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--bg-muted);
    font-size: 13px;
  }

  .guide-k {
    color: var(--text-secondary);
    font-weight: 600;
    flex-shrink: 0;
  }

  .guide-v {
    color: var(--text-primary);
    text-align: right;
    word-break: break-all;
  }
</style>
