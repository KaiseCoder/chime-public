<script lang="ts">
  import { checkDomainReachability } from '../lib/bridge';
  import { generateStrongPassword, validateLanBindIp, validatePassword, validateUrlForMode } from '../lib/validate';
  import type { DeployConfig, NetCheckResult, ProbeReport, ProxyMode } from '../lib/types';

  interface Props {
    config: DeployConfig;
    probe: ProbeReport;
  }

  let { config = $bindable(), probe }: Props = $props();

  let showPw = $state(false);
  let checkingDns = $state(false);
  let netCheck = $state<NetCheckResult | null>(null);

  let pwErr = $derived(config.webPassword ? validatePassword(config.webPassword) : null);
  let urlErr = $derived(
    config.publicUrl
      ? validateUrlForMode(config.publicUrl, config.proxyMode, config.lanBindIp, config.bindPort)
      : null,
  );
  let lanErr = $derived(validateLanBindIp(config.proxyMode, config.lanBindIp));
  let portsBusy = $derived(probe.port80InUse || probe.port443InUse);

  function selectMode(mode: ProxyMode) {
    config.proxyMode = mode;
    if (mode === 'lan_direct') {
      if ((!config.lanBindIp || config.lanBindIp === '127.0.0.1') && probe.lanIps.length > 0) {
        config.lanBindIp = probe.lanIps[0];
      }
      if (!config.publicUrl && config.lanBindIp && config.lanBindIp !== '127.0.0.1') {
        config.publicUrl = `http://${config.lanBindIp}:${config.bindPort}`;
      }
    } else if (mode === 'local_reverse_proxy' && (probe.isMacos || probe.isWindows)) {
      if (!config.publicUrl.trim()) {
        config.publicUrl = `http://127.0.0.1:${config.bindPort}`;
      }
    }
  }

  function applyLanIp(ip: string) {
    config.lanBindIp = ip;
    config.publicUrl = `http://${ip}:${config.bindPort}`;
  }

  function fillStrongPw() {
    config.webPassword = generateStrongPassword(16);
    showPw = true;
  }

  async function runNetCheck() {
    if (!config.publicUrl.trim()) return;
    checkingDns = true;
    try {
      netCheck = await checkDomainReachability(config.publicUrl);
    } finally {
      checkingDns = false;
    }
  }
</script>

<div class="page-header">
  <h1>第 4 步：设置密码、访问地址与反代方式</h1>
  <p>仅需填写这 3 项，其余安全密钥与容器权限由部署助手自动生成并隔离保护。</p>
</div>

<div class="card">
  <div class="card-title">
    <span>1. 网页登录密码（至少 12 位）</span>
    <button type="button" class="btn btn-secondary btn-sm" onclick={fillStrongPw}>生成随机强密码</button>
  </div>
  <div class="pw-row">
    <input
      class="input mono"
      type={showPw ? 'text' : 'password'}
      bind:value={config.webPassword}
      placeholder="请输入至少 12 位强密码（例如字母+数字+符号）"
    />
    <button type="button" class="btn btn-secondary" onclick={() => (showPw = !showPw)}>
      {showPw ? '隐藏' : '显示'}
    </button>
  </div>
  {#if pwErr}
    <div class="hint err-text">{pwErr}</div>
  {:else}
    <div class="hint">密码仅用于本次写入服务器 .env（0600 权限），助手本身不保存密码。</div>
  {/if}
</div>

<div class="card">
  <div class="card-title">2. 选择反向代理与 HTTPS 接入方式</div>
  {#if portsBusy}
    <div class="alert alert-warn" style="margin-bottom: 12px;">
      检测到目标机器 80/443 端口已被占用（如已装 1Panel / 宝塔 / Nginx），建议选择「本机已有反代」。
    </div>
  {/if}

  <div class="mode-grid">
    <button
      type="button"
      class="mode-card"
      class:selected={config.proxyMode === 'auto_caddy'}
      onclick={() => selectMode('auto_caddy')}
    >
      <div class="mc-title">方式 1：内置自动 HTTPS</div>
      <div class="mc-desc">适合全新云服务器，填域名后自动申请并续签证书。</div>
    </button>

    <button
      type="button"
      class="mode-card"
      class:selected={config.proxyMode === 'local_reverse_proxy'}
      onclick={() => selectMode('local_reverse_proxy')}
    >
      <div class="mc-title">方式 2：本机已有反代</div>
      <div class="mc-desc">配合 1Panel / 宝塔 / Nginx / Cloudflare Tunnel（监听 127.0.0.1）。</div>
    </button>

    <button
      type="button"
      class="mode-card"
      class:selected={config.proxyMode === 'lan_direct'}
      onclick={() => selectMode('lan_direct')}
    >
      <div class="mc-title">方式 2b：局域网免域名直连</div>
      <div class="mc-desc">仅绑定指定内网网卡 IP，适合家庭 NAS / 本机试用。</div>
    </button>

    <button
      type="button"
      class="mode-card"
      class:selected={config.proxyMode === 'docker_proxy_net'}
      onclick={() => selectMode('docker_proxy_net')}
    >
      <div class="mc-title">方式 3：Docker 反代网络</div>
      <div class="mc-desc">加入 Nginx Proxy Manager / Traefik 所在的外部容器网络。</div>
    </button>
  </div>

  <div class="field-grid" style="margin-top: 16px;">
    <div class="field full">
      <label for="public-url">浏览器实际访问地址</label>
      <div class="pw-row">
        <input
          id="public-url"
          class="input"
          bind:value={config.publicUrl}
          placeholder={config.proxyMode === 'lan_direct' ? 'http://192.168.1.50:6088' : 'https://chat.yourdomain.com'}
        />
        {#if config.proxyMode !== 'lan_direct'}
          <button type="button" class="btn btn-secondary" disabled={checkingDns} onclick={runNetCheck}>
            {checkingDns ? '检测中...' : '检测 DNS/端口'}
          </button>
        {/if}
      </div>
      {#if urlErr}
        <span class="hint err-text">{urlErr}</span>
      {/if}
    </div>

    {#if config.proxyMode === 'local_reverse_proxy' || config.proxyMode === 'lan_direct'}
      <div class="field">
        <label for="bind-port">本机监听端口</label>
        <input id="bind-port" class="input" type="number" min="1024" max="65535" bind:value={config.bindPort} />
      </div>
    {/if}

    {#if config.proxyMode === 'lan_direct'}
      <div class="field">
        <label for="lan-ip">绑定内网网卡 IPv4</label>
        <input id="lan-ip" class="input mono" bind:value={config.lanBindIp} placeholder="例如 192.168.1.50" />
        {#if lanErr}
          <span class="hint err-text">{lanErr}</span>
        {/if}
        {#if probe.lanIps.length > 0}
          <div class="ip-chips">
            <span class="hint">点击填入本机探测 IP：</span>
            {#each probe.lanIps as ip}
              <button type="button" class="ip-chip mono" onclick={() => applyLanIp(ip)}>{ip}</button>
            {/each}
          </div>
        {/if}
      </div>
    {/if}

    {#if config.proxyMode === 'docker_proxy_net'}
      <div class="field full">
        <label for="proxy-net">Docker 外部反代网络名</label>
        <input id="proxy-net" class="input mono" bind:value={config.proxyNetwork} placeholder="proxy" />
        {#if probe.dockerNetworks.length > 0}
          <span class="hint">当前宿主机网络：{probe.dockerNetworks.join('、')}</span>
        {/if}
      </div>
    {/if}
  </div>

  {#if netCheck}
    <div class="alert {netCheck.resolvedIps.length > 0 ? 'alert-info' : 'alert-warn'}" style="margin-top: 12px;">
      <div>
        <strong>DNS 解析：</strong>
        {#if netCheck.resolvedIps.length > 0}
          <span class="mono">{netCheck.resolvedIps.join(', ')}</span>
          · 80 端口：{netCheck.port80Open ? '通' : '未通'} · 443 端口：{netCheck.port443Open ? '通' : '未通'}
        {:else}
          暂未解析到 IP
        {/if}
      </div>
      {#each netCheck.notes as n}
        <div class="hint" style="margin-top: 4px;">{n}</div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .pw-row {
    display: flex;
    gap: 8px;
  }

  .err-text {
    color: var(--err);
    margin-top: 5px;
  }

  .mode-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .mode-card {
    text-align: left;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    border: 1.5px solid var(--border-subtle);
    background: var(--bg-muted);
    cursor: pointer;
    transition: border-color 0.14s ease, background-color 0.14s ease;
  }

  .mode-card.selected {
    border-color: var(--brand);
    background: var(--brand-soft);
  }

  .mc-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary);
  }

  .mc-desc {
    margin-top: 4px;
    font-size: 12px;
    color: var(--text-secondary);
    line-height: 1.4;
  }

  @media (max-width: 720px) {
    .mode-grid {
      grid-template-columns: 1fr;
    }
  }

  .ip-chips {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin-top: 6px;
  }

  .ip-chip {
    border: 1px solid var(--border-strong);
    background: var(--bg-muted);
    color: var(--brand-hover);
    border-radius: 999px;
    padding: 2px 9px;
    font-size: 12px;
    cursor: pointer;
  }

  .ip-chip:hover {
    border-color: var(--brand);
    background: var(--brand-soft);
  }
</style>
