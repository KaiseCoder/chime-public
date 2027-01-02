use deployer_core::{
    engine::{poll_init_once, probe_target, run_deploy, run_doctor, run_uninstall, run_upgrade},
    inspect::{inspect_bundle, inspect_deb},
    netcheck::check_domain_reachability,
    validate::validate_arch_match,
    BundleInspection, DebInspection, DeployConfig, DeployLogEvent, DeployProgressEvent,
    DeployResult, DeployTarget, DoctorReport, InitWatchStatus, NetCheckResult, ProbeReport,
    UninstallOptions,
};
use std::path::Path;
use tauri::{AppHandle, Emitter};

#[tauri::command]
async fn inspect_bundle_cmd(path: String) -> Result<BundleInspection, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_bundle(Path::new(&path)).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn inspect_deb_cmd(path: String) -> Result<DebInspection, String> {
    tauri::async_runtime::spawn_blocking(move || inspect_deb(Path::new(&path)).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn validate_arch_match_cmd(
    target_arch: String,
    bundle: BundleInspection,
    deb: DebInspection,
) -> Result<(), String> {
    validate_arch_match(&target_arch, &bundle, &deb).map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_domain_cmd(domain_or_url: String) -> Result<NetCheckResult, String> {
    Ok(check_domain_reachability(&domain_or_url).await)
}

#[tauri::command]
async fn probe_target_cmd(target: DeployTarget) -> Result<ProbeReport, String> {
    probe_target(&target).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_deploy_cmd(app: AppHandle, config: DeployConfig) -> Result<DeployResult, String> {
    let app_p = app.clone();
    let app_l = app.clone();
    run_deploy(
        &config,
        move |stage, percent, message| {
            let _ = app_p.emit(
                "deploy-progress",
                DeployProgressEvent {
                    stage: stage.to_string(),
                    percent,
                    message: message.to_string(),
                },
            );
        },
        move |stream, line| {
            let _ = app_l.emit(
                "deploy-log",
                DeployLogEvent {
                    stream: stream.to_string(),
                    line: line.to_string(),
                },
            );
        },
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn poll_init_once_cmd(
    target: DeployTarget,
    install_dir: String,
    attempts: u32,
) -> Result<InitWatchStatus, String> {
    poll_init_once(&target, &install_dir, attempts)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_upgrade_cmd(
    app: AppHandle,
    target: DeployTarget,
    install_dir: String,
    bundle_path: String,
) -> Result<String, String> {
    let app_p = app.clone();
    let app_l = app.clone();
    run_upgrade(
        &target,
        &install_dir,
        &bundle_path,
        move |stage, percent, message| {
            let _ = app_p.emit(
                "deploy-progress",
                DeployProgressEvent {
                    stage: stage.to_string(),
                    percent,
                    message: message.to_string(),
                },
            );
        },
        move |stream, line| {
            let _ = app_l.emit(
                "deploy-log",
                DeployLogEvent {
                    stream: stream.to_string(),
                    line: line.to_string(),
                },
            );
        },
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_uninstall_cmd(
    app: AppHandle,
    target: DeployTarget,
    install_dir: String,
    options: UninstallOptions,
) -> Result<String, String> {
    let app_p = app.clone();
    let app_l = app.clone();
    run_uninstall(
        &target,
        &install_dir,
        &options,
        move |stage, percent, message| {
            let _ = app_p.emit(
                "deploy-progress",
                DeployProgressEvent {
                    stage: stage.to_string(),
                    percent,
                    message: message.to_string(),
                },
            );
        },
        move |stream, line| {
            let _ = app_l.emit(
                "deploy-log",
                DeployLogEvent {
                    stream: stream.to_string(),
                    line: line.to_string(),
                },
            );
        },
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_doctor_cmd(target: DeployTarget, install_dir: String) -> Result<DoctorReport, String> {
    run_doctor(&target, &install_dir)
        .await
        .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            inspect_bundle_cmd,
            inspect_deb_cmd,
            validate_arch_match_cmd,
            check_domain_cmd,
            probe_target_cmd,
            start_deploy_cmd,
            poll_init_once_cmd,
            start_upgrade_cmd,
            start_uninstall_cmd,
            run_doctor_cmd,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Chime Deployer");
}
