<script lang="ts">
  import type { AppMode } from '../lib/types';

  interface Props {
    mode: AppMode;
    currentStep: number;
    maxVisitedStep: number;
    isPreview: boolean;
    onSelectMode: (mode: AppMode) => void;
    onSelectStep: (step: number) => void;
  }

  let { mode, currentStep, maxVisitedStep, isPreview, onSelectMode, onSelectStep }: Props = $props();

  const steps = [
    { id: 1, title: '选择目标', desc: '云服务器 / 本机' },
    { id: 2, title: '环境体检', desc: '架构 / Docker / 端口' },
    { id: 3, title: '选择文件', desc: '离线包 + 客户端' },
    { id: 4, title: '填写配置', desc: '密码 / 地址 / 反代' },
    { id: 5, title: '一键部署', desc: '进度 / 扫码激活' },
  ];
</script>

<aside class="rail">
  <div class="brand">
    <div class="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 128 128" width="28" height="28">
        <defs>
          <linearGradient id="rail-bg" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="#2EC4BC" />
            <stop offset="100%" stop-color="#11838D" />
          </linearGradient>
        </defs>
        <rect width="128" height="128" rx="28" fill="url(#rail-bg)" />
        <path d="M 24 70 C 24 53.2, 36.8 42.5, 56 42.5 C 75.2 42.5, 88 53.2, 88 70 C 88 86.8, 75.2 97.5, 56 97.5 C 51.4 97.5, 47.4 96.8, 43.8 95.8 C 39.2 99.2, 32.8 101.4, 28.4 100.8 C 26.2 100.5, 25.8 98.4, 27.2 96.2 C 29.6 92.6, 30.2 89.2, 28.6 85.4 C 25.5 80.6, 24 75.6, 24 70 Z" fill="#fff" />
        <circle cx="42.5" cy="70" r="4.3" fill="#138E96" fill-opacity="0.6" />
        <circle cx="56" cy="70" r="4.3" fill="#138E96" fill-opacity="0.82" />
        <circle cx="69.5" cy="70" r="4.3" fill="#138E96" />
      </svg>
    </div>
    <div>
      <div class="brand-name">Chime 部署助手</div>
      <div class="brand-sub">v1.0 · {isPreview ? '浏览器预览' : '桌面版'}</div>
    </div>
  </div>

  <div class="section-label">全新安装向导</div>
  <nav class="step-list" aria-label="部署步骤">
    {#each steps as s}
      {@const active = mode === 'deploy' && currentStep === s.id}
      {@const done = mode === 'deploy' && s.id < currentStep}
      {@const clickable = mode === 'deploy' && s.id <= maxVisitedStep}
      <button
        type="button"
        class="step-item"
        class:active
        class:done
        disabled={!clickable && mode === 'deploy'}
        onclick={() => {
          onSelectMode('deploy');
          if (s.id <= maxVisitedStep) onSelectStep(s.id);
        }}
      >
        <span class="step-num">{done ? '✓' : s.id}</span>
        <span class="step-text">
          <span class="step-title">{s.title}</span>
          <span class="step-desc">{s.desc}</span>
        </span>
      </button>
    {/each}
  </nav>

  <div class="section-label">维护工具</div>
  <div class="tool-list">
    <button
      type="button"
      class="tool-btn"
      class:active={mode === 'upgrade'}
      onclick={() => onSelectMode('upgrade')}
    >
      <span>一键升级网关</span>
    </button>
    <button
      type="button"
      class="tool-btn"
      class:active={mode === 'doctor'}
      onclick={() => onSelectMode('doctor')}
    >
      <span>一键诊断与状态</span>
    </button>
    <button
      type="button"
      class="tool-btn"
      class:active={mode === 'uninstall'}
      onclick={() => onSelectMode('uninstall')}
    >
      <span>一键卸载与清理</span>
    </button>
  </div>

  <div class="rail-foot">
    <div class="trust-pill">
      <span class="dot"></span>
      <span>开源可查 · 凭据仅存内存</span>
    </div>
    <p class="foot-note">密码与私钥仅用于当前会话连接，绝不写入本地磁盘或上报外部。</p>
  </div>
</aside>

<style>
  .rail {
    background: var(--bg-rail);
    color: #e6f2f4;
    display: flex;
    flex-direction: column;
    padding: 20px 16px 16px;
    border-right: 1px solid #19363c;
    user-select: none;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 11px;
    padding: 2px 4px 18px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  }

  .brand-mark {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .brand-name {
    font-size: 15px;
    font-weight: 700;
    color: #fff;
  }

  .brand-sub {
    font-size: 11.5px;
    color: #8ab0b8;
    margin-top: 2px;
  }

  .section-label {
    margin: 18px 6px 8px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.05em;
    color: #7ea3ab;
  }

  .step-list,
  .tool-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .step-item,
  .tool-btn {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 10px;
    border: none;
    border-radius: 9px;
    background: transparent;
    color: #c7dde1;
    text-align: left;
    cursor: pointer;
    transition: background-color 0.14s ease, color 0.14s ease;
  }

  .step-item:hover:not(:disabled),
  .tool-btn:hover {
    background: rgba(255, 255, 255, 0.07);
  }

  .step-item:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .step-item.active,
  .tool-btn.active {
    background: rgba(27, 168, 166, 0.22);
    color: #ffffff;
  }

  .step-num {
    width: 24px;
    height: 24px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 700;
    background: rgba(255, 255, 255, 0.1);
    color: #cbe2e6;
    flex-shrink: 0;
  }

  .step-item.active .step-num {
    background: #1ba8a6;
    color: #fff;
  }

  .step-item.done .step-num {
    background: #15803d;
    color: #fff;
  }

  .step-text {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .step-title {
    font-size: 13.5px;
    font-weight: 600;
    line-height: 1.2;
  }

  .step-desc {
    font-size: 11.5px;
    color: #88acb4;
    margin-top: 2px;
  }

  .tool-btn {
    font-size: 13px;
    font-weight: 550;
    padding: 9px 12px;
  }

  .rail-foot {
    margin-top: auto;
    padding-top: 14px;
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }

  .trust-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    font-weight: 600;
    color: #9be7e2;
  }

  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #2ec4bc;
  }

  .foot-note {
    margin: 6px 0 0;
    font-size: 11px;
    line-height: 1.45;
    color: #7ea3ab;
  }
</style>
