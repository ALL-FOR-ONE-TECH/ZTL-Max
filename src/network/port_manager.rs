//! # Dynamic Port Manager
//! 
//! Provides resilient port management with automatic failover when ports are blocked or killed.
//! This prevents detection and termination by dynamically switching to new ports when needed.

use std::net::TcpListener;
use std::sync::Arc;
use tokio::sync::RwLock;
use log::{info, warn, error};
use rand::Rng;

/// Port range for dynamic allocation (IANA dynamic/private ports)
const PORT_RANGE_START: u16 = 49152;
const PORT_RANGE_END: u16 = 65535;
const MAX_PORT_ATTEMPTS: u32 = 100;

/// Manages dynamic port allocation with blacklisting and failover
pub struct PortManager {
    current_port: Arc<RwLock<u16>>,
    port_range: (u16, u16),
    blacklisted_ports: Arc<RwLock<Vec<u16>>>,
    preferred_port: Option<u16>,
}

impl PortManager {
    /// Create a new port manager with default dynamic port range
    pub fn new() -> Self {
        Self {
            current_port: Arc::new(RwLock::new(0)),
            port_range: (PORT_RANGE_START, PORT_RANGE_END),
            blacklisted_ports: Arc::new(RwLock::new(Vec::new())),
            preferred_port: None,
        }
    }
    
    /// Create a port manager with a preferred starting port
    pub fn with_preferred_port(preferred: u16) -> Self {
        Self {
            current_port: Arc::new(RwLock::new(0)),
            port_range: (PORT_RANGE_START, PORT_RANGE_END),
            blacklisted_ports: Arc::new(RwLock::new(Vec::new())),
            preferred_port: Some(preferred),
        }
    }
    
    /// Find an available port dynamically
    pub async fn find_available_port(&self) -> Result<u16, std::io::Error> {
        // Try preferred port first if set
        if let Some(preferred) = self.preferred_port {
            if self.is_port_available(preferred).await {
                let mut current = self.current_port.write().await;
                *current = preferred;
                info!("Using preferred port: {}", preferred);
                return Ok(preferred);
            }
        }
        
        let blacklisted = self.blacklisted_ports.read().await;
        let mut rng = rand::thread_rng();
        
        for attempt in 0..MAX_PORT_ATTEMPTS {
            let port = rng.gen_range(self.port_range.0..=self.port_range.1);
            
            // Skip blacklisted ports
            if blacklisted.contains(&port) {
                continue;
            }
            
            // Try to bind to check availability
            if self.is_port_available(port).await {
                let mut current = self.current_port.write().await;
                *current = port;
                info!("Found available port: {} (attempt {})", port, attempt + 1);
                return Ok(port);
            }
        }
        
        error!("Failed to find available port after {} attempts", MAX_PORT_ATTEMPTS);
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "No available ports found in dynamic range"
        ))
    }
    
    /// Check if a specific port is available (for binding)
    async fn is_port_available(&self, port: u16) -> bool {
        // BUG FIX #3: Bind to 0.0.0.0 to match the actual server bind address.
        // Testing 127.0.0.1 and binding the server to 0.0.0.0 can differ on Linux
        // due to SO_REUSEADDR / IPV6_V6ONLY rules, causing a false "port free" check.
        match TcpListener::bind(format!("0.0.0.0:{}", port)) {
            Ok(_) => {
                // Port is available
                true
            }
            Err(_) => {
                // Port is in use or unavailable
                false
            }
        }
    }
    
    /// Check if port is actively serving (by trying to connect)
    fn is_port_serving(port: u16) -> bool {
        use std::net::TcpStream;
        match TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", port).parse().unwrap_or_else(|_| "127.0.0.1:0".parse().unwrap()),
            std::time::Duration::from_millis(500)
        ) {
            Ok(_) => true,  // Connection succeeded = server is running
            Err(_) => false, // Connection failed = server is down
        }
    }
    
    /// Get the current active port
    pub async fn get_current_port(&self) -> u16 {
        *self.current_port.read().await
    }
    
    /// Blacklist a port (typically after it's been killed)
    pub async fn blacklist_port(&self, port: u16) {
        let mut blacklisted = self.blacklisted_ports.write().await;
        if !blacklisted.contains(&port) {
            blacklisted.push(port);
            warn!("Port {} blacklisted", port);
        }
    }
    
    /// Clear the blacklist (useful for periodic cleanup)
    pub async fn clear_blacklist(&self) {
        let mut blacklisted = self.blacklisted_ports.write().await;
        blacklisted.clear();
        info!("Port blacklist cleared");
    }
    
    /// Monitor port health and trigger callback on failure
    pub async fn monitor_port_health<F>(&self, on_failure: F) 
    where
        F: Fn(u16) + Send + 'static,
    {
        // Initial delay to let server start
        tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;
        
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
            
            let current_port = self.get_current_port().await;
            
            if current_port == 0 {
                // No port assigned yet
                continue;
            }
            
            // Check if server is still responding (try to connect)
            if !Self::is_port_serving(current_port) {
                warn!("Port {} is no longer responding!", current_port);
                
                // Blacklist the killed port
                self.blacklist_port(current_port).await;
                
                // Trigger failure callback
                on_failure(current_port);
            }
        }
    }
}

impl Default for PortManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_find_available_port() {
        let manager = PortManager::new();
        let port = manager.find_available_port().await.unwrap();
        assert!(port >= PORT_RANGE_START && port <= PORT_RANGE_END);
    }
    
    #[tokio::test]
    async fn test_blacklist_port() {
        let manager = PortManager::new();
        manager.blacklist_port(50000).await;
        
        let blacklisted = manager.blacklisted_ports.read().await;
        assert!(blacklisted.contains(&50000));
    }
    
    #[tokio::test]
    async fn test_preferred_port() {
        let manager = PortManager::with_preferred_port(8080);
        // Test will use preferred port if available, or find another
        let port = manager.find_available_port().await.unwrap();
        assert!(port > 0);
    }
}
