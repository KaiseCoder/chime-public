<script lang="ts">
  import StepConfig from './components/StepConfig.svelte';
  import StepDeploy from './components/StepDeploy.svelte';
  import StepFiles from './components/StepFiles.svelte';
  import StepProbe from './components/StepProbe.svelte';
  import StepRail from './components/StepRail.svelte';
  import StepTarget from './components/StepTarget.svelte';
  import DoctorView from './components/DoctorView.svelte';
  import UninstallView from './components/UninstallView.svelte';
  import UpgradeView from './components/UpgradeView.svelte';
  import { isTauriRuntime, probeTarget, startDeploy } from './lib/bridge';
  import type {
    AppMode,
    BundleInspection,
    DebInspection,
    DeployConfig,
    DeployLogEvent,
    DeployProgressEvent,
    DeployResult,
    ProbeReport,
  } from './lib/types';
  import {
    normalizePublicUrl,
    validateFilesArch,
    validateLanBindIp,
    validatePassword,
    validateUrlForMode,
  } from './lib/validate';

  let mode = $state<AppMode>('deploy');
  let currentStep = $state(1);
  let maxVisitedStep = $state(1);

  let config = $state<DeployConfig>({
    target: {
      kind: 'remote_ssh',
      ssh: {
        host: '',
        port: 22,
        username: 'root',
        authKind: 'password',
        password: '',
        privateKeyPath: '',
        passphrase: '',
      },
      installDir: '/opt/chime',
    },
    bundlePath: '',
    debPath: '',
    webPassword: '',
    publicUrl: '',
    proxyMode: 'auto_caddy',
    bindPort: 6088,
    lanBindIp: '',
    proxyNetwork: 'proxy',
    autoInstallDocker: true,
    dockerUseCnMirror: true,
    autoCreateSwap: true,
  });

  let probing = $state(false);
  let probeError = $state<string | null>(null);
  let probe = $state<ProbeReport | null>(null);

  let bundle = $state<BundleInspection | null>(null);
  let deb = $state<DebInspection | null>(null);

  let deploying = $state(false);
  let deployProgress = $state<DeployProgressEvent>({ stage: 'idle', percent: 0, message: '准备开始部署' });
  let deployLogs = $state<DeployLogEvent[]>([]);
  let deployResult = $state<DeployResult | null>(null);
  let deployError = $state<string | null>(null);

  const isPreview = !isTauriRuntime();

  async function runProbeAndNext() {
    probeError = null;
    probing = true;
    try {
      const report = await probeTarget(config.target);
      probe = report;
      if ((report.port80InUse || report.port443InUse) && config.proxyMode === 'auto_caddy') {
        config.proxyMode = 'local_reverse_proxy';
      }
      if (report.isMacos || report.isWindows) {
        if (report.lanIps.length > 0) {
          config.proxyMode = 'lan_direct';
          config.lanBindIp = report.lanIps[0];
          config.publicUrl = `http://${report.lanIps[0]}:${config.bindPort}`;
        } else {
          config.proxyMode = 'local_reverse_proxy';
          config.lanBindIp = '';
          config.publicUrl = `http://127.0.0.1:${config.bindPort}`;
        }
      }
      currentStep = 2;
      if (maxVisitedStep < 2) maxVisitedStep = 2;
    } catch (e) {
      probeError = String(e);
    } finally {
      probing = false;
    }
  }

  let canGoNext = $derived.by(() => {
    if (currentStep === 2) {
      if (!probe) return false;
      if (config.target.kind === 'local_docker' && (!probe.dockerRunning || !probe.composeV2)) {
        return false;
      }
      return true;
    }
    if (currentStep === 3) {
      if (!probe || !bundle || !deb) return false;
      return validateFilesArch(probe.arch, bundle, deb) === null;
    }
    if (currentStep === 4) {
      return (
        validatePassword(config.webPassword) === null &&
        validateUrlForMode(config.publicUrl, config.proxyMode, config.lanBindIp, config.bindPort) === null &&
        validateLanBindIp(config.proxyMode, config.lanBindIp) === null
      );
    }
    return false;
  });

  async function startDeploymentFlow() {
    if (!bundle || !deb) return;
    config.bundlePath = bundle.path;
    config.debPath = deb.path;
    config.publicUrl = normalizePublicUrl(config.publicUrl);

    currentStep = 5;
    if (maxVisitedStep < 5) maxVisitedStep = 5;
    deploying = true;
    deployResult = null;
    deployError = null;
    deployLogs = [];
    deployProgress = { stage: 'connect', percent: 3, message: '正在初始化部署流程...' };

    try {
      deployResult = await startDeploy(
        config,
        (ev) => (deployProgress = ev),
        (l) => (deployLogs = [...deployLogs.slice(-250), l]),
      );
    } catch (e) {
      deployError = String(e);
    } finally {
      deploying = false;
    }
  }

  function handleNext() {
    if (currentStep === 2) {
      currentStep = 3;
      if (maxVisitedStep < 3) maxVisitedStep = 3;
    } else if (currentStep === 3) {
      currentStep = 4;
      if (maxVisitedStep < 4) maxVisitedStep = 4;
    } else if (currentStep === 4) {
      void startDeploymentFlow();
    }
  }
</script>

<div class="app-shell">
  <StepRail
    {mode}
    {currentStep}
    {maxVisitedStep}
    {isPreview}
    onSelectMode={(m) => (mode = m)}
    onSelectStep={(s) => (currentStep = s)}
  />

  <main class="main-pane">
    <div class="workspace-scroll">
      <div class="workspace-inner">
        {#if mode === 'upgrade'}
          <UpgradeView bind:target={config.target} defaultInstallDir={deployResult?.installDir ?? probe?.existingInstallDirs[0] ?? ''} />
        {:else if mode === 'doctor'}
          <DoctorView bind:target={config.target} defaultInstallDir={deployResult?.installDir ?? probe?.existingInstallDirs[0] ?? ''} />
        {:else if mode === 'uninstall'}
          <UninstallView bind:target={config.target} defaultInstallDir={deployResult?.installDir ?? probe?.existingInstallDirs[0] ?? ''} />
        {:else if currentStep === 1}
          <StepTarget
            bind:target={config.target}
            {probing}
            error={probeError}
            onTestConnect={runProbeAndNext}
          />
        {:else if currentStep === 2 && probe}
          <StepProbe {probe} bind:config onReprobe={runProbeAndNext} />
        {:else if currentStep === 3 && probe}
          <StepFiles targetArch={probe.arch} bind:bundle bind:deb />
        {:else if currentStep === 4 && probe}
          <StepConfig bind:config {probe} />
        {:else if currentStep === 5}
          <StepDeploy
            target={config.target}
            {deploying}
            progress={deployProgress}
            logs={deployLogs}
            result={deployResult}
            error={deployError}
            onRetry={startDeploymentFlow}
          />
        {/if}
      </div>
    </div>

    {#if mode === 'deploy' && currentStep > 1}
      <footer class="footer-bar">
        <button
          type="button"
          class="btn btn-secondary"
          disabled={deploying}
          onclick={() => (currentStep = Math.max(1, currentStep - 1))}
        >
          ← 上一步
        </button>

        {#if currentStep < 5}
          <button type="button" class="btn btn-primary" disabled={!canGoNext} onclick={handleNext}>
            {currentStep === 4 ? '开始一键部署 →' : '下一步 →'}
          </button>
        {:else}
          <span class="hint">安装目录：<span class="mono">{deployResult?.installDir ?? config.target.installDir}</span></span>
        {/if}
      </footer>
    {/if}
  </main>
</div>
