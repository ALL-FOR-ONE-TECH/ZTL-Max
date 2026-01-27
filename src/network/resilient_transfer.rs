//! # Resilient File Transfer
//! 
//! Provides resume-capable chunked file transfers with exponential backoff retry logic.
//! Optimized for low-bandwidth and unreliable network connections.

use std::path::Path;
use std::time::Duration;
use tokio::fs::{File, metadata};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use log::{info, warn, error};
use serde::{Serialize, Deserialize};

/// Default chunk size (256 KB) - balanced for low bandwidth
const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;

/// Maximum number of retries per chunk
const MAX_RETRIES: u32 = 10;

/// Progress tracking data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub total_chunks: u64,
    pub uploaded_chunks: u64,
    pub file_size: u64,
    pub chunk_size: usize,
}

impl TransferProgress {
    pub fn percentage(&self) -> f64 {
        if self.total_chunks == 0 {
            0.0
        } else {
            (self.uploaded_chunks as f64 / self.total_chunks as f64) * 100.0
        }
    }
}

/// Resilient file transfer manager
pub struct ResilientTransfer {
    chunk_size: usize,
    max_retries: u32,
    base_delay: Duration,
}

impl ResilientTransfer {
    /// Create a new resilient transfer manager with default settings
    pub fn new() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_retries: MAX_RETRIES,
            base_delay: Duration::from_secs(1),
        }
    }
    
    /// Create with custom chunk size
    pub fn with_chunk_size(chunk_size: usize) -> Self {
        Self {
            chunk_size,
            max_retries: MAX_RETRIES,
            base_delay: Duration::from_secs(1),
        }
    }
    
    /// Upload file with resume capability
    pub async fn upload_with_resume<F, Fut>(
        &self,
        file_path: &Path,
        upload_fn: F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F: Fn(Vec<u8>, u64) -> Fut,
        Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
    {
        let file_size = metadata(file_path).await?.len();
        let total_chunks = (file_size + self.chunk_size as u64 - 1) / self.chunk_size as u64;
        
        info!("Starting upload: {} bytes in {} chunks", file_size, total_chunks);
        
        let progress_file = format!("{}.progress", file_path.display());
        
        // Load or create progress
        let mut progress = self.load_progress(&progress_file, file_size, total_chunks).await?;
        
        if progress.uploaded_chunks > 0 {
            info!("Resuming upload from chunk {}/{}", progress.uploaded_chunks, total_chunks);
        }
        
        let mut file = File::open(file_path).await?;
        
        // Seek to resume position
        file.seek(tokio::io::SeekFrom::Start(
            progress.uploaded_chunks * self.chunk_size as u64
        )).await?;
        
        // Upload remaining chunks
        while progress.uploaded_chunks < total_chunks {
            let chunk = self.read_chunk(&mut file).await?;
            
            // Upload chunk with retry logic
            self.upload_chunk_with_retry(
                &chunk,
                progress.uploaded_chunks,
                &upload_fn
            ).await?;
            
            progress.uploaded_chunks += 1;
            
            // Save progress
            self.save_progress(&progress_file, &progress).await?;
            
            // Log progress
            if progress.uploaded_chunks % 10 == 0 || progress.uploaded_chunks == total_chunks {
                info!(
                    "Upload progress: {}/{} chunks ({:.1}%)",
                    progress.uploaded_chunks,
                    total_chunks,
                    progress.percentage()
                );
            }
        }
        
        // Cleanup progress file
        let _ = tokio::fs::remove_file(&progress_file).await;
        
        info!("Upload completed successfully");
        Ok(())
    }
    
    /// Download file with resume capability
    pub async fn download_with_resume<F, Fut>(
        &self,
        output_path: &Path,
        total_size: u64,
        download_fn: F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F: Fn(u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, Box<dyn std::error::Error>>>,
    {
        let total_chunks = (total_size + self.chunk_size as u64 - 1) / self.chunk_size as u64;
        
        info!("Starting download: {} bytes in {} chunks", total_size, total_chunks);
        
        let progress_file = format!("{}.progress", output_path.display());
        
        // Load or create progress
        let mut progress = self.load_progress(&progress_file, total_size, total_chunks).await?;
        
        if progress.uploaded_chunks > 0 {
            info!("Resuming download from chunk {}/{}", progress.uploaded_chunks, total_chunks);
        }
        
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .open(output_path)
            .await?;
        
        // Seek to resume position
        file.seek(tokio::io::SeekFrom::Start(
            progress.uploaded_chunks * self.chunk_size as u64
        )).await?;
        
        // Download remaining chunks
        while progress.uploaded_chunks < total_chunks {
            let chunk_size = std::cmp::min(
                self.chunk_size,
                (total_size - progress.uploaded_chunks * self.chunk_size as u64) as usize
            );
            
            // Download chunk with retry logic
            let chunk = self.download_chunk_with_retry(
                progress.uploaded_chunks * self.chunk_size as u64,
                chunk_size,
                &download_fn
            ).await?;
            
            // Write chunk to file
            file.write_all(&chunk).await?;
            
            progress.uploaded_chunks += 1;
            
            // Save progress
            self.save_progress(&progress_file, &progress).await?;
            
            // Log progress
            if progress.uploaded_chunks % 10 == 0 || progress.uploaded_chunks == total_chunks {
                info!(
                    "Download progress: {}/{} chunks ({:.1}%)",
                    progress.uploaded_chunks,
                    total_chunks,
                    progress.percentage()
                );
            }
        }
        
        // Cleanup progress file
        let _ = tokio::fs::remove_file(&progress_file).await;
        
        info!("Download completed successfully");
        Ok(())
    }
    
    /// Read a chunk from file
    async fn read_chunk(&self, file: &mut File) -> Result<Vec<u8>, std::io::Error> {
        let mut buffer = vec![0u8; self.chunk_size];
        let bytes_read = file.read(&mut buffer).await?;
        buffer.truncate(bytes_read);
        Ok(buffer)
    }
    
    /// Upload chunk with exponential backoff retry
    async fn upload_chunk_with_retry<F, Fut>(
        &self,
        chunk: &[u8],
        index: u64,
        upload_fn: &F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F: Fn(Vec<u8>, u64) -> Fut,
        Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>>,
    {
        let mut attempt = 0;
        
        loop {
            match upload_fn(chunk.to_vec(), index).await {
                Ok(_) => return Ok(()),
                Err(e) if attempt < self.max_retries => {
                    attempt += 1;
                    let delay = self.calculate_backoff_delay(attempt);
                    warn!(
                        "Chunk {} upload failed (attempt {}/{}): {}. Retrying in {:?}",
                        index, attempt, self.max_retries, e, delay
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(e) => {
                    error!("Chunk {} upload failed after {} attempts", index, self.max_retries);
                    return Err(e);
                }
            }
        }
    }
    
    /// Download chunk with exponential backoff retry
    async fn download_chunk_with_retry<F, Fut>(
        &self,
        offset: u64,
        size: usize,
        download_fn: &F,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>>
    where
        F: Fn(u64, usize) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, Box<dyn std::error::Error>>>,
    {
        let mut attempt = 0;
        
        loop {
            match download_fn(offset, size).await {
                Ok(chunk) => return Ok(chunk),
                Err(e) if attempt < self.max_retries => {
                    attempt += 1;
                    let delay = self.calculate_backoff_delay(attempt);
                    warn!(
                        "Chunk download failed at offset {} (attempt {}/{}): {}. Retrying in {:?}",
                        offset, attempt, self.max_retries, e, delay
                    );
                    tokio::time::sleep(delay).await;
                }
                Err(e) => {
                    error!("Chunk download failed at offset {} after {} attempts", offset, self.max_retries);
                    return Err(e);
                }
            }
        }
    }
    
    /// Calculate exponential backoff delay
    fn calculate_backoff_delay(&self, attempt: u32) -> Duration {
        let multiplier = 2_u32.pow(attempt.min(6)); // Cap at 2^6 = 64
        self.base_delay * multiplier
    }
    
    /// Load progress from file
    async fn load_progress(
        &self,
        progress_file: &str,
        file_size: u64,
        total_chunks: u64,
    ) -> Result<TransferProgress, Box<dyn std::error::Error>> {
        match tokio::fs::read_to_string(progress_file).await {
            Ok(json) => {
                let progress: TransferProgress = serde_json::from_str(&json)?;
                Ok(progress)
            }
            Err(_) => {
                // Create new progress
                Ok(TransferProgress {
                    total_chunks,
                    uploaded_chunks: 0,
                    file_size,
                    chunk_size: self.chunk_size,
                })
            }
        }
    }
    
    /// Save progress to file
    async fn save_progress(
        &self,
        progress_file: &str,
        progress: &TransferProgress,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let json = serde_json::to_string(progress)?;
        let mut file = tokio::fs::File::create(progress_file).await?;
        file.write_all(json.as_bytes()).await?;
        Ok(())
    }
}

impl Default for ResilientTransfer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_progress_percentage() {
        let progress = TransferProgress {
            total_chunks: 100,
            uploaded_chunks: 50,
            file_size: 1024000,
            chunk_size: 10240,
        };
        
        assert_eq!(progress.percentage(), 50.0);
    }
    
    #[test]
    fn test_backoff_calculation() {
        let transfer = ResilientTransfer::new();
        
        let delay1 = transfer.calculate_backoff_delay(1);
        let delay2 = transfer.calculate_backoff_delay(2);
        let delay3 = transfer.calculate_backoff_delay(3);
        
        assert_eq!(delay1, Duration::from_secs(2));
        assert_eq!(delay2, Duration::from_secs(4));
        assert_eq!(delay3, Duration::from_secs(8));
    }
}
