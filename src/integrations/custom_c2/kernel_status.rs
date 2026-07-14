//! GET /api/admin/kernel-status - Live kernel driver capability report
//! Reads from vanguard::get_caps() (global Vanguard state). Zero IPC per request.

use actix_web::{get, HttpRequest, HttpResponse};
use serde::Serialize;
use once_cell::sync::Lazy;
use tokio::sync::RwLock;
use crate::security::authentication::is_session_valid;
use crate::kernel::vanguard;

#[derive(Serialize, Clone)]
pub struct KernelStatusResponse {
    pub platform:                &'static str,
    pub arch:                    &'static str,
    pub driver_loaded:           bool,
    pub capabilities:            KernelCaps,
    pub detection_reduction_pct: u8,
    pub ipc_channel:             &'static str,
    pub mode:                    &'static str,
}

#[derive(Serialize, Clone)]
pub struct KernelCaps {
    pub dkom:           bool,
    pub etw_patch:      bool,
    pub edr_intercept:  bool,
    pub syscall_unhook: bool,
    pub ebpf:           bool,
    pub esf_mute:       bool,
}

const PLATFORM: &str =
    if      cfg!(target_os = "windows")  { "windows" }
    else if cfg!(target_os = "macos")    { "macos" }
    else if cfg!(target_os = "linux")    { "linux" }
    else if cfg!(target_os = "freebsd")  { "freebsd" }
    else if cfg!(target_os = "openbsd")  { "openbsd" }
    else if cfg!(target_os = "netbsd")   { "netbsd" }
    else if cfg!(target_os = "dragonfly"){ "dragonfly-bsd" }
    else if cfg!(target_os = "solaris")  { "solaris" }
    else                                  { "unknown" };

const ARCH: &str =
    if      cfg!(target_arch = "x86_64")    { "x86_64" }
    else if cfg!(target_arch = "aarch64")   { "aarch64" }
    else if cfg!(target_arch = "x86")       { "x86" }
    else if cfg!(target_arch = "riscv64")   { "riscv64" }
    else if cfg!(target_arch = "mips")      { "mips" }
    else if cfg!(target_arch = "mips64")    { "mips64" }
    else if cfg!(target_arch = "powerpc64") { "powerpc64" }
    else if cfg!(target_arch = "s390x")     { "s390x" }
    else                                     { "unknown" };

const IPC_CHANNEL: &str =
    if cfg!(all(target_os = "windows", feature = "kernel-driver")) {
        "KMDF \\\\.\\ZtlDriver"
    } else if cfg!(all(target_os = "linux", feature = "kernel-driver")) {
        "eBPF /sys/fs/bpf/ztl_cmd"
    } else if cfg!(all(target_os = "macos", feature = "kernel-driver")) {
        "IOKit com.ztl.ZtlDriver"
    } else if cfg!(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")) {
        "kld /dev/ztl"
    } else {
        "userland-only"
    };

static CACHED: Lazy<RwLock<Option<(KernelStatusResponse, std::time::Instant)>>> =
    Lazy::new(|| RwLock::new(None));

fn build_status() -> KernelStatusResponse {
    let caps = vanguard::get_caps();
    let reduction_pct = (caps.detection_reduction() * 100.0).round() as u8;
    let mode = if caps.loaded { "ring-0 (kernel)" } else { "ring-3 (userland)" };
    let platform = if PLATFORM == "linux"
        && (std::path::Path::new("/system/build.prop").exists()
            || std::env::var("ANDROID_ROOT").is_ok())
    { "android" } else { PLATFORM };

    KernelStatusResponse {
        platform,
        arch: ARCH,
        driver_loaded: caps.loaded,
        capabilities: KernelCaps {
            dkom:           caps.dkom_available,
            etw_patch:      caps.etw_patch_available,
            edr_intercept:  caps.edr_intercept,
            syscall_unhook: caps.syscall_unhook,
            ebpf:           caps.ebpf_attached,
            esf_mute:       caps.dkom_available && cfg!(target_os = "macos"),
        },
        detection_reduction_pct: reduction_pct,
        ipc_channel: IPC_CHANNEL,
        mode,
    }
}

#[get("/api/admin/kernel-status")]
pub async fn kernel_status_handler(req: HttpRequest) -> HttpResponse {
    if !is_session_valid(&req).await {
        return HttpResponse::Unauthorized().json(serde_json::json!({ "error": "authentication required" }));
    }
    {
        let cache = CACHED.read().await;
        if let Some((ref s, ref ts)) = *cache {
            if ts.elapsed().as_secs() < 5 {
                return HttpResponse::Ok().append_header(("Cache-Control","no-cache")).json(s);
            }
        }
    }
    let status = tokio::task::spawn_blocking(build_status).await.unwrap_or_else(|_| build_status());
    { let mut c = CACHED.write().await; *c = Some((status.clone(), std::time::Instant::now())); }
    HttpResponse::Ok().append_header(("Cache-Control","no-cache")).json(&status)
}
