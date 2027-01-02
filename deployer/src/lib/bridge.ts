import type {
  BundleInspection,
  DebInspection,
  DeployConfig,
  DeployLogEvent,
  DeployProgressEvent,
  DeployResult,
  DeployTarget,
  DoctorReport,
  InitWatchStatus,
  NetCheckResult,
  ProbeReport,
  UninstallOptions,
} from './types';
import { isSafeHttpUrl } from './validate';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function pickLocalFile(title: string, filters: { name: string; extensions: string[] }[]): Promise<string | null> {
  if (!isTauriRuntime()) {
    return filters[0]?.extensions.includes('deb')
      ? '/Users/demo/Downloads/client-4.1.0-amd64.deb'
      : '/Users/demo/Downloads/Chime-2.7.0-linux-amd64.tar.gz';
  }
  const { open } = await import('@tauri-apps/plugin-dialog');
  const selected = await open({
    title,
    multiple: false,
    directory: false,
    filters,
  });
  return typeof selected === 'string' ? selected : null;
}

export async function pickLocalDirectory(title: string): Promise<string | null> {
  if (!isTauriRuntime()) {
    return '/Users/demo/Chime/Chime-2.7.0';
  }
  const { open } = await import('@tauri-apps/plugin-dialog');
  const selected = await open({
    title,
    multiple: false,
    directory: true,
  });
  return typeof selected === 'string' ? selected : null;
}

export async function openExternalUrl(url: string): Promise<void> {
  if (!isSafeHttpUrl(url)) {
    throw new Error('仅支持打开 http:// 或 https:// 网址');
  }
  if (!isTauriRuntime()) {
    window.open(url, '_blank', 'noopener,noreferrer');
    return;
  }
  const { openUrl } = await import('@tauri-apps/plugin-opener');
  await openUrl(url);
}

export async function inspectBundleFile(path: string): Promise<BundleInspection> {
  if (!isTauriRuntime()) {
    const isArm = path.toLowerCase().includes('arm64');
    const isUpgrade = path.toLowerCase().includes('upgrade');
    return {
      path,
      fileName: path.split(/[\\/]/).pop() || 'Chime-2.7.0-linux-amd64.tar.gz',
      sizeBytes: isUpgrade ? 56_800_000 : 235_800_000,
      sha256: '4f9b2c1d88a120b7e49e1c3f8a92d011e4a5f79b6c1d3e2f0a9b8c7d6e5f4a3b',
      sidecarSha256Path: `${path}.sha256`,
      sidecarSha256Matched: true,
      kind: isUpgrade ? 'upgrade' : 'full',
      version: '2.7.0',
      arch: isArm ? 'arm64' : 'amd64',
      hasCaddy: !isUpgrade,
      hasMacCompose: isArm,
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<BundleInspection>('inspect_bundle_cmd', { path });
}

export async function inspectDebFile(path: string): Promise<DebInspection> {
  if (!isTauriRuntime()) {
    const isArm = path.toLowerCase().includes('arm64');
    return {
      path,
      fileName: path.split(/[\\/]/).pop() || 'client-4.1.0-amd64.deb',
      sizeBytes: 148_000_000,
      sha256: '9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d',
      packageName: 'desktop-client',
      version: '4.1.0',
      arch: isArm ? 'arm64' : 'amd64',
      verifiedRemotelyRequired: false,
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<DebInspection>('inspect_deb_cmd', { path });
}

export async function checkDomainReachability(domainOrUrl: string): Promise<NetCheckResult> {
  if (!isTauriRuntime()) {
    return {
      domain: domainOrUrl.replace(/^https?:\/\//i, '').split('/')[0],
      resolvedIps: ['203.0.113.10'],
      port80Open: true,
      port443Open: true,
      notes: ['预览模式模拟：域名已解析且 80/443 连通'],
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<NetCheckResult>('check_domain_cmd', { domainOrUrl });
}

export async function probeTarget(target: DeployTarget): Promise<ProbeReport> {
  if (!isTauriRuntime()) {
    return {
      osName: target.kind === 'local_docker' ? 'Darwin' : 'Linux',
      osPretty: target.kind === 'local_docker' ? 'macOS (OrbStack 预览)' : 'Debian GNU/Linux 12 (bookworm)',
      arch: target.kind === 'local_docker' ? 'arm64' : 'x86_64',
      isMacos: target.kind === 'local_docker',
      isWindows: false,
      memTotalMb: 2048,
      swapTotalMb: 0,
      diskAvailMb: 28400,
      dockerInstalled: true,
      dockerRunning: true,
      composeV2: true,
      port80InUse: false,
      port443InUse: false,
      port6088InUse: false,
      isRoot: true,
      hasSudo: true,
      lanIps: ['192.168.1.50'],
      dockerNetworks: ['bridge', 'proxy'],
      existingInstallDirs: ['/opt/chime/Chime-2.6.0'],
      sshFingerprint: target.kind === 'remote_ssh' ? 'SHA256:PreviewFingerprintDemoOnly0000' : null,
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<ProbeReport>('probe_target_cmd', { target });
}

export async function startDeploy(
  config: DeployConfig,
  onProgress: (ev: DeployProgressEvent) => void,
  onLog: (ev: DeployLogEvent) => void,
): Promise<DeployResult> {
  if (!isTauriRuntime()) {
    const steps: DeployProgressEvent[] = [
      { stage: 'connect', percent: 8, message: '预览模式：建立连接...' },
      { stage: 'upload_bundle', percent: 26, message: '预览模式：上传离线部署包...' },
      { stage: 'images', percent: 54, message: '预览模式：导入网关与运行底座镜像...' },
      { stage: 'build_runtime', percent: 76, message: '预览模式：打包运行镜像...' },
      { stage: 'start', percent: 92, message: '预览模式：启动容器并等待健康检查...' },
      { stage: 'ready', percent: 100, message: '服务已启动！请打开网页完成扫码登录' },
    ];
    for (const step of steps) {
      onProgress(step);
      onLog({ stream: 'stdout', line: `[${step.stage}] ${step.message}` });
      await new Promise((r) => setTimeout(r, 350));
    }
    return {
      success: true,
      installDir: `${config.target.installDir}/Chime-2.7.0`,
      publicUrl: config.publicUrl,
      proxyMode: config.proxyMode,
      bindPort: config.bindPort,
      gatewayContainer: 'chime-gateway',
      runtimeContainer: 'chime-runtime',
      proxyNetwork: config.proxyNetwork,
      initReady: false,
      message: '预览模式部署完成',
    };
  }

  const { invoke } = await import('@tauri-apps/api/core');
  const { listen } = await import('@tauri-apps/api/event');
  const unlistenP = await listen<DeployProgressEvent>('deploy-progress', (e) => onProgress(e.payload));
  const unlistenL = await listen<DeployLogEvent>('deploy-log', (e) => onLog(e.payload));
  try {
    return await invoke<DeployResult>('start_deploy_cmd', { config });
  } finally {
    unlistenP();
    unlistenL();
  }
}

export async function pollInitOnce(
  target: DeployTarget,
  installDir: string,
  attempts: number,
): Promise<InitWatchStatus> {
  if (!isTauriRuntime()) {
    return {
      ready: attempts >= 2,
      attempts,
      message: attempts >= 2 ? '预览模式：初始化同步已完成！' : '预览模式：等待浏览器扫码登录...',
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<InitWatchStatus>('poll_init_once_cmd', { target, installDir, attempts });
}

export async function startUpgrade(
  target: DeployTarget,
  installDir: string,
  bundlePath: string,
  onProgress: (ev: DeployProgressEvent) => void,
  onLog: (ev: DeployLogEvent) => void,
): Promise<string> {
  if (!isTauriRuntime()) {
    onProgress({ stage: 'upgrade', percent: 50, message: '预览模式：执行无感升级...' });
    onLog({ stream: 'stdout', line: 'chime-gateway 升级演示完成' });
    await new Promise((r) => setTimeout(r, 400));
    onProgress({ stage: 'upgrade_done', percent: 100, message: '升级完成' });
    return '预览模式升级完成';
  }
  const { invoke } = await import('@tauri-apps/api/core');
  const { listen } = await import('@tauri-apps/api/event');
  const unlistenP = await listen<DeployProgressEvent>('deploy-progress', (e) => onProgress(e.payload));
  const unlistenL = await listen<DeployLogEvent>('deploy-log', (e) => onLog(e.payload));
  try {
    return await invoke<string>('start_upgrade_cmd', { target, installDir, bundlePath });
  } finally {
    unlistenP();
    unlistenL();
  }
}

export async function startUninstall(
  target: DeployTarget,
  installDir: string,
  options: UninstallOptions,
  onProgress: (ev: DeployProgressEvent) => void,
  onLog: (ev: DeployLogEvent) => void,
): Promise<string> {
  if (!isTauriRuntime()) {
    onProgress({ stage: 'stop', percent: 35, message: '预览模式：停止并移除容器...' });
    onLog({ stream: 'stdout', line: 'chime-gateway / chime-runtime removed (preview)' });
    await new Promise((r) => setTimeout(r, 350));
    onProgress({ stage: 'uninstall_done', percent: 100, message: '预览模式：卸载与清理完成' });
    return '预览模式：已完成卸载与清理';
  }
  const { invoke } = await import('@tauri-apps/api/core');
  const { listen } = await import('@tauri-apps/api/event');
  const unlistenP = await listen<DeployProgressEvent>('deploy-progress', (e) => onProgress(e.payload));
  const unlistenL = await listen<DeployLogEvent>('deploy-log', (e) => onLog(e.payload));
  try {
    return await invoke<string>('start_uninstall_cmd', { target, installDir, options });
  } finally {
    unlistenP();
    unlistenL();
  }
}

export async function runDoctor(target: DeployTarget, installDir: string): Promise<DoctorReport> {
  if (!isTauriRuntime()) {
    return {
      installDir,
      publicUrl: 'https://chat.example.org',
      statusOutput: 'chime-gateway   running (healthy)\nchime-runtime   running (healthy)',
      doctorOutput: '容器权限、端口与证书状态正常（预览模式）',
      rawRedacted: '=== STATUS ===\nchime-gateway running (healthy)\n=== DOCTOR ===\nOK',
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<DoctorReport>('run_doctor_cmd', { target, installDir });
}
