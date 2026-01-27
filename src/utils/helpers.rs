//! ZTL's Swiss Army Knife - The Little Helpers That Make Everything Work!
//! 
//! This module is like that handy toolbox in your garage - small but indispensable. It contains
//! all the utility functions that other modules rely on to do their job smoothly. Think of it
//! as ZTL's helpful assistant that handles the small but important details.
//! 
//! ## The Port Management Problem
//! 
//! One of the biggest headaches in network applications is port conflicts. You want to run
//! your server on port 8080, but something else is already using it! Instead of crashing
//! or giving up, ZTL's utilities are smart about this:
//! 
//! * **Smart Port Finding**: We start with your preferred port, but if it's busy, we politely
//!   try the next one, then the next, until we find one that's free
//! * **Random Port Fallback**: If we can't find anything in the normal range, we pick a
//!   random high port that's almost guaranteed to be available
//! * **Graceful Logging**: We tell you exactly what's happening so you're never left guessing
//! 
//! ## Why This Matters
//! 
//! Imagine trying to start ZTL and getting a cryptic "Address already in use" error.
//! Frustrating, right? Our utilities eliminate that frustration by:
//! 
//! - Automatically finding alternative ports when your first choice is taken
//! - Providing clear, helpful error messages
//! - Making port conflicts a thing of the past
//! - Ensuring ZTL can start up reliably every time
//! 
//! It's the difference between "ERROR: Port 8080 in use" and "Port 8080 was busy, 
//! using port 8082 instead" - much more user-friendly!

use std::net::{TcpListener, SocketAddr, IpAddr, Ipv4Addr};
use log::{info, warn};
use thiserror::Error;
use rand::Rng;

/// Errors that can occur in utility operations
#[derive(Error, Debug)]
pub enum UtilsError {
    /// Network-related errors (port binding, connection, etc.)
    #[error("Network error: {0}")]
    NetworkError(String),
}

/// Find an available port, starting from the preferred port and incrementing if not available
/// 
/// This function will:
/// 1. Try the preferred port first
/// 2. If busy, increment and try next port
/// 3. After max attempts, try a random high port
/// 4. Log port changes and failures
/// 
/// # Arguments
/// 
/// * `preferred_port` - The initial port to try
/// * `max_attempts` - Maximum number of ports to try after the preferred port
/// 
/// # Returns
/// 
/// * `Result<u16, UtilsError>` - The available port or an error
/// 
/// # Example
/// 
/// ```
/// let port = find_available_port(8080, Some(10))?;
/// println!("Found available port: {}", port);
/// ```
pub fn find_available_port(preferred_port: u16, max_attempts: Option<u16>) -> Result<u16, UtilsError> {
    let mut port = preferred_port;
    let max_attempts = max_attempts.unwrap_or(100);
    
    for attempt in 0..max_attempts {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), port);
        match TcpListener::bind(addr) {
            Ok(_) => {
                if attempt > 0 {
                    info!("Port {} was busy, using port {} instead", preferred_port, port);
                }
                return Ok(port);
            },
            Err(e) => {
                warn!("Port {} is not available: {}", port, e);
                port = port.wrapping_add(1);
            }
        }
    }
    
    // If all attempts failed, try a random high port
    let random_port = generate_random_port(49152, 65535)?;
    info!("Could not find available port after {} attempts, using random port {}", max_attempts, random_port);
    Ok(random_port)
}

/// Generate a random port within a specified range
/// 
/// This function will:
/// 1. Generate a random port in the given range
/// 2. Verify the port is available
/// 3. Return the port or an error
/// 
/// # Arguments
/// 
/// * `min` - Minimum port number (inclusive)
/// * `max` - Maximum port number (inclusive)
/// 
/// # Returns
/// 
/// * `Result<u16, UtilsError>` - A random available port or an error
/// 
/// # Example
/// 
/// ```
/// let port = generate_random_port(49152, 65535)?;
/// println!("Generated random port: {}", port);
/// ```
pub fn generate_random_port(min: u16, max: u16) -> Result<u16, UtilsError> {
    if min >= max {
        return Err(UtilsError::NetworkError("Invalid port range".to_string()));
    }
    
    let mut rng = rand::thread_rng();
    let port = rng.gen_range(min..=max);
    
    // Verify the port is available
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), port);
    match TcpListener::bind(addr) {
        Ok(_) => Ok(port),
        Err(e) => Err(UtilsError::NetworkError(format!("Random port {} is not available: {}", port, e))),
    }
}

/// Unit tests for utility functions
#[cfg(test)]
mod tests {
    use super::*;

    /// Test that find_available_port returns a valid port
    #[test]
    fn test_find_available_port() {
        let port = find_available_port(8080, Some(10)).unwrap();
        assert!(port >= 8080 && port < 8090);
    }
}
