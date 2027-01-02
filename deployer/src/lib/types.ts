export type TargetKind = 'remote_ssh' | 'local_docker';
export type SshAuthKind = 'password' | 'private_key';
export type ProxyMode = 'auto_caddy' | 'local_reverse_proxy' | 'lan_direct' | 'docker_proxy_net';
export type BundleKind = 'full' | 'upgrade';
export type AppMode = 'deploy' | 'upgrade' | 'doctor' | 'uninstall';

export interface SshTarget {
  host: string;
  port: number;
  username: string;
  authKind: SshAuthKind;
  password: string;
  privateKeyPath: string;
  passphrase: string;
}

export interface DeployTarget {
  kind: TargetKind;
  ssh: SshTarget | null;
  installDir: string;
}

export interface BundleInspection {
  path: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  sidecarSha256Path: string | null;
  sidecarSha256Matched: boolean | null;
  kind: BundleKind;
  version: string;
  arch: string;
  hasCaddy: boolean;
  hasMacCompose: boolean;
}

export interface DebInspection {
  path: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  packageName: string | null;
  version: string | null;
  arch: string;
  verifiedRemotelyRequired: boolean;
}

export interface ProbeReport {
  osName: string;
  osPretty: string;
  arch: string;
  isMacos: boolean;
  isWindows: boolean;
  memTotalMb: number;
  swapTotalMb: number;
  diskAvailMb: number;
  dockerInstalled: boolean;
  dockerRunning: boolean;
  composeV2: boolean;
  port80InUse: boolean;
  port443InUse: boolean;
  port6088InUse: boolean;
  isRoot: boolean;
  hasSudo: boolean;
  lanIps: string[];
  dockerNetworks: string[];
  existingInstallDirs: string[];
  sshFingerprint: string | null;
}

export interface DeployConfig {
  target: DeployTarget;
  bundlePath: string;
  debPath: string;
  webPassword: string;
  publicUrl: string;
  proxyMode: ProxyMode;
  bindPort: number;
  lanBindIp: string;
  proxyNetwork: string;
  autoInstallDocker: boolean;
  dockerUseCnMirror: boolean;
  autoCreateSwap: boolean;
}

export interface NetCheckResult {
  domain: string;
  resolvedIps: string[];
  port80Open: boolean;
  port443Open: boolean;
  notes: string[];
}

export interface DeployProgressEvent {
  stage: string;
  percent: number;
  message: string;
}

export interface DeployLogEvent {
  stream: string;
  line: string;
}

export interface DeployResult {
  success: boolean;
  installDir: string;
  publicUrl: string;
  proxyMode: ProxyMode;
  bindPort: number;
  gatewayContainer: string;
  runtimeContainer: string;
  proxyNetwork: string;
  initReady: boolean;
  message: string;
}

export interface InitWatchStatus {
  ready: boolean;
  attempts: number;
  message: string;
}

export interface DoctorReport {
  installDir: string;
  publicUrl: string;
  statusOutput: string;
  doctorOutput: string;
  rawRedacted: string;
}

export interface UninstallOptions {
  purgeData: boolean;
  removeImages: boolean;
  removeDir: boolean;
}
