//! Network environment probe — fills the network section of EnvironmentFeatures.

use super::vector::EnvironmentFeatures;

pub fn probe(env: &mut EnvironmentFeatures) {
    env.outbound_443   = test_port_443() as u8;
    env.outbound_80    = test_port_80() as u8;
    env.dns_working    = test_dns() as u8;
    env.tls_inspection = detect_tls_inspection() as u8;
    env.proxy_detected = detect_proxy() as u8;
    env.virtual_nic    = detect_virtual_nic() as u8;

    log::debug!("[net_probe] 443={} 80={} dns={} tls_mitm={} proxy={} vnic={}",
        env.outbound_443, env.outbound_80, env.dns_working,
        env.tls_inspection, env.proxy_detected, env.virtual_nic);
}

/// Test if port 443 is reachable (1s timeout)
fn test_port_443() -> bool {
    use std::net::TcpStream;
    use std::time::Duration;
    TcpStream::connect_timeout(
        &"8.8.8.8:443".parse().unwrap(),
        Duration::from_secs(1)
    ).is_ok()
}

/// Test if port 80 is reachable
fn test_port_80() -> bool {
    use std::net::TcpStream;
    use std::time::Duration;
    TcpStream::connect_timeout(
        &"8.8.8.8:80".parse().unwrap(),
        Duration::from_secs(1)
    ).is_ok()
}

/// Test DNS resolution (no subprocess)
fn test_dns() -> bool {
    use std::net::ToSocketAddrs;
    "google.com:443".to_socket_addrs().map(|mut i| i.next().is_some()).unwrap_or(false)
}

/// Detect TLS inspection proxy by checking certificate issuer
fn detect_tls_inspection() -> bool {
    // Heuristic: if HTTPS_PROXY or SSL_CERT_FILE env vars are set, likely corp proxy
    std::env::var("HTTPS_PROXY").is_ok()
        || std::env::var("SSL_CERT_FILE").is_ok()
        || detect_corporate_proxy_env()
}

fn detect_corporate_proxy_env() -> bool {
    #[cfg(target_os = "windows")]
    {
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
            .ok()
            .and_then(|k| k.get_value::<u32, _>("ProxyEnable").ok())
            .map(|v| v != 0)
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    { std::env::var("http_proxy").is_ok() || std::env::var("HTTP_PROXY").is_ok() }
}

/// Detect outbound proxy
fn detect_proxy() -> bool {
    std::env::var("HTTP_PROXY").is_ok()
        || std::env::var("http_proxy").is_ok()
        || std::env::var("HTTPS_PROXY").is_ok()
}

/// Detect virtual/VM network adapters
fn detect_virtual_nic() -> bool {
    #[cfg(target_os = "windows")]
    {
        const VIRTUAL_ADAPTERS: &[&str] = &[
            "vmware", "virtualbox", "vbox", "hyper-v", "virtual",
            "tap", "loopback adapter", "vmxnet",
        ];
        winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
            .open_subkey("SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}")
            .map(|k| {
                k.enum_keys().flatten().any(|subkey_name| {
                    k.open_subkey(&subkey_name).ok()
                        .and_then(|sk| sk.get_value::<String, _>("DriverDesc").ok())
                        .map(|desc| VIRTUAL_ADAPTERS.iter()
                            .any(|v| desc.to_lowercase().contains(v)))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/sys/class/net")
            .map(|d| d.flatten().any(|e| {
                let name = e.file_name().to_string_lossy().to_lowercase();
                name.starts_with("veth") || name.starts_with("virbr")
                    || name.starts_with("docker") || name.starts_with("vmnet")
            }))
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    { false }
}
