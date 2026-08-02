//! # Multi-Provider Tunnel Manager
//! 
//! Provides resilient tunneling with automatic failover across multiple providers.
//! If one provider fails or is blocked, automatically switches to the next available provider.

use async_trait::async_trait;
use log::{info, warn, error};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Result type for tunnel operations
pub type TunnelResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Trait for tunnel provider implementations
#[async_trait]
pub trait TunnelProvider: Send + Sync {
    /// Create a tunnel to the specified local port
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String>;
    
    /// Check if the tunnel is still alive
    async fn is_alive(&self) -> bool;
    
    /// Get the provider name
    fn get_name(&self) -> &str;
    
    /// Cleanup/stop the tunnel
    async fn cleanup(&self) -> TunnelResult<()> {
        Ok(())
    }
}

/// Ngrok tunnel provider (primary)
pub struct NgrokProvider {
    api_endpoint: String,
}

impl NgrokProvider {
    pub fn new() -> Self {
        Self {
            api_endpoint: "http://127.0.0.1:4040/api/tunnels".to_string(),
        }
    }
}

#[async_trait]
impl TunnelProvider for NgrokProvider {
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String> {
        info!("Creating ngrok tunnel for port {}", local_port);

        // ── Path 1: Legacy-C2 SDK (Rust ngrok crate) ─────────────────────
        #[cfg(feature = "legacy-c2")]
        {
            use crate::network::ngrok::setup_ngrok_tunnel;
            let url = setup_ngrok_tunnel(local_port).await;
            if !url.is_empty() {
                return Ok(url);
            }
            // Fall through to process-based if SDK fails
        }

        // ── Path 2: ngrok.exe process (works without legacy-c2 feature) ──
        // Requires: ngrok.exe in PATH + NGROK_AUTHTOKEN env var set.
        // ngrok http <port> --log=stdout --log-format=json
        let auth_token = std::env::var("NGROK_AUTHTOKEN")
            .or_else(|_| std::env::var("NGROK_AUTH_TOKEN"))
            .unwrap_or_default();

        // If no authtoken, skip silently (ngrok CLI will fail without it anyway)
        if auth_token.is_empty() {
            return Err("Ngrok authtoken not set (set NGROK_AUTHTOKEN env var)".into());
        }

        let mut cmd = tokio::process::Command::new("ngrok");
        cmd.args(&[
                "http",
                &local_port.to_string(),
                "--log=stdout",
                "--log-format=json",
                &format!("--authtoken={}", auth_token),
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }

        let mut child = cmd.spawn().map_err(|e| {
            format!("ngrok.exe not found or failed to start: {}", e)
        })?;

        // Read stdout JSON lines looking for the tunnel URL
        if let Some(stdout) = child.stdout.take() {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let reader = BufReader::new(stdout);
            let mut lines = reader.lines();
            let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(15);

            loop {
                if tokio::time::Instant::now() > deadline { break; }
                match tokio::time::timeout(
                    tokio::time::Duration::from_secs(2),
                    lines.next_line()
                ).await {
                    Ok(Ok(Some(line))) => {
                        // ngrok JSON log line: {"url":"https://...","msg":"started tunnel",...}
                        if line.contains("started tunnel") || line.contains("url") {
                            if let Some(url) = extract_url_from_line(&line) {
                                if url.starts_with("https://") {
                                    // Keep child alive in background
                                    tokio::spawn(async move { let _ = child.wait().await; });
                                    return Ok(url);
                                }
                            }
                        }
                    }
                    _ => break,
                }
            }
        }

        let _ = child.kill().await;
        Err("ngrok started but no tunnel URL found within timeout".into())
    }

    
    async fn is_alive(&self) -> bool {
        // Check ngrok API endpoint
        match reqwest::get(&self.api_endpoint).await {
            Ok(response) => response.status().is_success(),
            Err(_) => false,
        }
    }
    
    fn get_name(&self) -> &str {
        "ngrok"
    }
}

/// Cloudflare Tunnel provider (cloudflared)
pub struct CloudflaredProvider {
    process_handle: Arc<RwLock<Option<tokio::process::Child>>>,
}

impl CloudflaredProvider {
    pub fn new() -> Self {
        Self {
            process_handle: Arc::new(RwLock::new(None)),
        }
    }
}

#[async_trait]
impl TunnelProvider for CloudflaredProvider {
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String> {
        // BUG T1 FIX: cloudflared was spawned without --loglevel=error, causing
        // visible console output on X11 desktops and noisy stderr detectable by
        // process monitors. Also missing CREATE_NO_WINDOW on Windows.
        // Fixed: suppress all output, hide console, use timeout-based URL read.
        let mut cmd = tokio::process::Command::new(obfstr::obfstr!("cloudflared"));
        cmd.args(&[
                "tunnel",
                "--url", &format!("http://localhost:{}", local_port),
                "--no-autoupdate",
                "--loglevel", "error",  // T1: suppress noise
            ])
            .stdout(std::process::Stdio::null())   // T1: no stdout
            .stderr(std::process::Stdio::piped()); // keep stderr only to parse URL

        // T1: hide console window on Windows (was missing)
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }

        let mut child = cmd.spawn()?;

        // Parse URL from stderr with a 20-second timeout (was infinite loop)
        if let Some(stderr) = child.stderr.take() {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let reader = BufReader::new(stderr);
            let mut lines = reader.lines();
            let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(20);

            loop {
                if tokio::time::Instant::now() > deadline { break; }
                match tokio::time::timeout(
                    tokio::time::Duration::from_secs(2),
                    lines.next_line()
                ).await {
                    Ok(Ok(Some(line))) => {
                        if line.contains("https://") && line.contains("trycloudflare.com") {
                            if let Some(url) = extract_url_from_line(&line) {
                                *self.process_handle.write().await = Some(child);
                                return Ok(url);
                            }
                        }
                    }
                    _ => break,
                }
            }
        }

        let _ = child.kill().await;
        Err("Failed to extract cloudflared tunnel URL (timeout)".into())
    }
    
    async fn is_alive(&self) -> bool {
        let handle = self.process_handle.read().await;
        if let Some(child) = handle.as_ref() {
            // Check if process is still running
            child.id().is_some()
        } else {
            false
        }
    }
    
    fn get_name(&self) -> &str {
        "cloudflared"
    }
    
    async fn cleanup(&self) -> TunnelResult<()> {
        let mut handle = self.process_handle.write().await;
        if let Some(mut child) = handle.take() {
            let _ = child.kill().await;
        }
        Ok(())
    }
}

/// LocalTunnel provider
pub struct LocalTunnelProvider;

impl LocalTunnelProvider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TunnelProvider for LocalTunnelProvider {
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String> {
        info!("Creating localtunnel tunnel for port {}", local_port);
        
        let output = tokio::process::Command::new("lt")
            .args(&["--port", &local_port.to_string()])
            .output()
            .await?;
        
        let output_str = String::from_utf8_lossy(&output.stdout);
        
        // Extract URL from output
        for line in output_str.lines() {
            if line.contains("https://") {
                if let Some(url) = extract_url_from_line(line) {
                    return Ok(url);
                }
            }
        }
        
        Err("Failed to extract localtunnel URL".into())
    }
    
    async fn is_alive(&self) -> bool {
        // LocalTunnel doesn't provide an easy way to check status
        // Return true and rely on connection failures to trigger failover
        true
    }
    
    fn get_name(&self) -> &str {
        "localtunnel"
    }
}

/// Serveo SSH tunnel provider (fallback)
pub struct ServeoProvider;

impl ServeoProvider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TunnelProvider for ServeoProvider {
    async fn create_tunnel(&self, local_port: u16) -> TunnelResult<String> {
        info!("Creating serveo SSH tunnel for port {}", local_port);
        
        // Serveo uses SSH tunneling
        // SECURITY: 'accept-new' accepts the key on first connect but REJECTS
        // changes on subsequent connects, preventing MITM by a rogue server.
        // 'StrictHostKeyChecking=no' (old) allowed silent MITM — removed.
        //
        // Known-hosts file is stored in the operator's config dir so the
        // fingerprint persists across restarts.
        let known_hosts_path = std::env::var("APPDATA")
            .or_else(|_| std::env::var("HOME"))
            .map(|d| std::path::PathBuf::from(d))
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".ztl_known_hosts");
        let known_hosts_str = known_hosts_path.to_string_lossy().to_string();

        let mut cmd = tokio::process::Command::new(obfstr::obfstr!("ssh"));
        cmd.args(&[
                "-o", "StrictHostKeyChecking=accept-new",  // reject changed keys
                "-o", &format!("UserKnownHostsFile={}", known_hosts_str),
                "-o", "ServerAliveInterval=30",
                "-o", "ServerAliveCountMax=3",
                "-o", "ExitOnForwardFailure=yes",
                "-N",
                "-R", &format!("80:localhost:{}", local_port),
                obfstr::obfstr!("serveo.net"),
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        
        // On Windows: hide the console window completely
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        
        // BUG FIX #5: `ssh -N` never exits — calling .output() waits forever.
        // Use .spawn() + async stderr reader with a timeout instead.
        let mut child = cmd.spawn()?;

        // Read stderr asynchronously looking for the URL
        // Serveo prints something like: "Forwarding HTTP traffic from https://xxx.serveo.net"
        if let Some(stderr) = child.stderr.take() {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let reader = BufReader::new(stderr);
            let mut lines = reader.lines();

            // Wait up to 15 seconds for Serveo to output the URL
            let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(15);
            loop {
                if tokio::time::Instant::now() > deadline {
                    break;
                }
                match tokio::time::timeout(
                    tokio::time::Duration::from_secs(2),
                    lines.next_line()
                ).await {
                    Ok(Ok(Some(line))) => {
                        if line.contains("https://") {
                            if let Some(url) = extract_url_from_line(&line) {
                                // Keep child alive in background (SSH tunnel must stay running)
                                tokio::spawn(async move { let _ = child.wait().await; });
                                return Ok(url);
                            }
                        }
                    }
                    _ => break,
                }
            }
        }

        // Kill the SSH process if we couldn't get a URL
        let _ = child.kill().await;
        Err("Failed to extract serveo URL (timeout or no URL in output)".into())
    }
    
    async fn is_alive(&self) -> bool {
        true
    }
    
    fn get_name(&self) -> &str {
        "serveo"
    }
}

/// Tunnel manager with multi-provider failover
pub struct TunnelManager {
    providers: Vec<Box<dyn TunnelProvider>>,
    current_provider_index: Arc<RwLock<usize>>,
    current_url: Arc<RwLock<String>>,
}

impl TunnelManager {
    /// Create a new tunnel manager with all available providers
    pub fn new() -> Self {
        Self {
            providers: vec![
                Box::new(NgrokProvider::new()),
                Box::new(super::doh_tunnel::DoHTunnelProvider::new()),
                Box::new(super::domain_front::DomainFrontProvider::new()),
                Box::new(CloudflaredProvider::new()),
                Box::new(LocalTunnelProvider::new()),
                Box::new(ServeoProvider::new()),
            ],
            current_provider_index: Arc::new(RwLock::new(0)),
            current_url: Arc::new(RwLock::new(String::new())),
        }
    }
    
    /// Create tunnel using primary provider (ngrok only)
    pub fn new_ngrok_only() -> Self {
        Self {
            providers: vec![
                Box::new(NgrokProvider::new()),
            ],
            current_provider_index: Arc::new(RwLock::new(0)),
            current_url: Arc::new(RwLock::new(String::new())),
        }
    }
    
    /// Try all providers until one succeeds
    pub async fn create_tunnel_resilient(&self, local_port: u16) -> TunnelResult<String> {
        let mut last_error = None;
        
        for (index, provider) in self.providers.iter().enumerate() {
            info!("Attempting tunnel via {}", provider.get_name());
            
            match provider.create_tunnel(local_port).await {
                Ok(url) => {
                    *self.current_provider_index.write().await = index;
                    *self.current_url.write().await = url.clone();
                    info!(" Tunnel established via {}: {}", provider.get_name(), url);
                    return Ok(url);
                }
                Err(e) => {
                    warn!(" {} failed: {}", provider.get_name(), e);
                    last_error = Some(e);
                    continue;
                }
            }
        }
        
        error!("All tunnel providers failed");
        Err(last_error.unwrap_or_else(|| "All tunnel providers failed".into()))
    }
    
    /// Get the current tunnel URL
    pub async fn get_current_url(&self) -> String {
        self.current_url.read().await.clone()
    }
    
    /// Get the current provider name
    pub async fn get_current_provider(&self) -> String {
        let index = *self.current_provider_index.read().await;
        self.providers.get(index)
            .map(|p| p.get_name().to_string())
            .unwrap_or_else(|| "none".to_string())
    }
    
    /// Check if current tunnel is alive
    pub async fn is_tunnel_alive(&self) -> bool {
        let index = *self.current_provider_index.read().await;
        if let Some(provider) = self.providers.get(index) {
            provider.is_alive().await
        } else {
            false
        }
    }
    
    /// Cleanup current tunnel
    pub async fn cleanup(&self) -> TunnelResult<()> {
        let index = *self.current_provider_index.read().await;
        if let Some(provider) = self.providers.get(index) {
            provider.cleanup().await?;
        }
        Ok(())
    }
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Helper function to extract URL from a line of text
fn extract_url_from_line(line: &str) -> Option<String> {
    // Look for https:// URLs
    if let Some(start) = line.find("https://") {
        let url_part = &line[start..];
        // Find the end of the URL (space, newline, or quote)
        let end = url_part.find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(url_part.len());
        Some(url_part[..end].to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_extract_url() {
        let line = "Your tunnel is at https://abc123.trycloudflare.com";
        let url = extract_url_from_line(line);
        assert_eq!(url, Some("https://abc123.trycloudflare.com".to_string()));
    }
    
    #[tokio::test]
    async fn test_tunnel_manager_creation() {
        let manager = TunnelManager::new();
        assert_eq!(manager.providers.len(), 4);
    }
}
