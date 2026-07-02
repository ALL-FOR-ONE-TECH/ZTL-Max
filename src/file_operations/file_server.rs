//! Welcome to ZTL's File Server - The Heart of File Operations!
//! 
//! This is where all the magic happens when it comes to files. Think of this module as your
//! personal file butler - it can show you what's in any folder, let you upload and download
//! files, preview almost anything you throw at it, and even create ZIP files on the fly.
//! 
//! ## What Makes This File Server Special?
//! 
//! Unlike a basic web server that just serves static files, our file server is like having
//! a smart assistant that understands your files:
//! 
//! * **Smart Previews**: Want to peek at an image, video, PDF, or code file? No problem!
//! * **Dual-Mode HTML Preview**: See web pages as they'd look in a browser OR as raw code
//! * **Instant ZIP Downloads**: Need a whole folder? We'll zip it up for you in seconds
//! * **Modern UI**: Beautiful starfield background animation that matches our login page
//! * **Secure Access**: Every operation requires authentication - no sneaky file access!
//! * **Smart File Handling**: We detect file types automatically and handle them perfectly
//! 
//! ## The User Experience
//! 
//! When you browse files with ZTL, you're not just looking at a boring directory listing.
//! You get a Netflix-like experience for your files:
//! - Hover over any file to see a preview thumbnail
//! - Click to get a full preview with syntax highlighting for code
//! - Download individual files or entire folders as ZIP
//! - Upload multiple files with a drag-and-drop interface
//! - Navigate with breadcrumb trails and back/forward buttons
//! 
//! ## Security First
//! 
//! Every single file operation goes through our authentication system. No valid session cookie?
//! No file access. It's that simple. We also sandbox HTML previews to prevent any nasty
//! surprises from malicious files.

use crate::core::config::Config;
use crate::utils::stealth_helpers::a1;
use actix_files::NamedFile;
use actix_multipart::Multipart;
use actix_web::{
    get, http::header::{ContentDisposition, DispositionType}, post, web, Error, HttpRequest,
    HttpResponse, Responder,
};
use futures::StreamExt; // For Multipart handling
use log::{error, info, warn};
use mime_guess::from_path;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write, Cursor};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::fs::create_dir_all;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use urlencoding::decode;
use zip::{write::FileOptions, ZipWriter};
use tokio_util::io::ReaderStream;

use tokio::fs::File;
use tokio::io::AsyncReadExt;
use std::sync::atomic::{AtomicBool, Ordering};

pub static FILESYSTEM_ENABLED: AtomicBool = AtomicBool::new(true);

#[derive(Debug, Clone)]
pub struct FileServer {
    root_path: String,
}

impl FileServer {
    pub fn new() -> Self {
        FileServer {
            root_path: "/".to_string(),
        }
    }
    
    pub fn get_root_path(&self) -> String {
        self.root_path.clone()
    }
    
    pub fn normalize_path(&self, path: &str) -> String {
        // Handle Windows drive paths (e.g., "C:/", "D:/folder")
        #[cfg(target_os = "windows")]
        {
            if path.len() >= 2 && path.chars().nth(1) == Some(':') {
                // Already a Windows path like "C:" or "C:/folder"
                return path.replace("/", "\\");
            }
        }
        
        let path = path.trim_matches('/');
        if path.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", path)
        }
    }
    
    pub fn resolve_path(&self, req: &HttpRequest) -> String {
        let query = req.query_string();
        let mut params = HashMap::new();
        
        // Parse query params manually
        if !query.is_empty() {
            for pair in query.split('&') {
                if let Some(idx) = pair.find('=') {
                    let key = &pair[..idx];
                    let val = &pair[idx + 1..];
                    params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
                }
            }
        }
        
        if let Some(p) = params.get("p") {
            let normalized = self.normalize_path(p);
            info!("Resolved path: {}", normalized);
            
            if !Path::new(&normalized).exists() {
                info!("Path does not exist: {}", normalized);
                self.get_root_path()
            } else {
                normalized
            }
        } else {
            self.get_root_path()
        }
    }
    
    pub fn error_page(&self, status: u16, message: &str) -> HttpResponse {
        let html = format!(r#"
        <!DOCTYPE html>
        <html>
        <head>
            <title>Error {}</title>
            <style>
                body {{ font-family: Arial, sans-serif; background: #0f172a; color: #f8fafc; text-align: center; padding: 50px; }}
                .container {{ background: #1e293b; padding: 30px; border-radius: 10px; max-width: 600px; margin: 0 auto; }}
                h1 {{ color: #ef4444; }}
                p {{ color: #94a3b8; }}
                a {{ color: #3b82f6; text-decoration: none; }}
                a:hover {{ text-decoration: underline; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Error {}</h1>
                <p>{}</p>
                <p><a href="/">Return to Home</a></p>
            </div>
        </body>
        </html>"#, status, status, message);
        
        HttpResponse::build(actix_web::http::StatusCode::from_u16(status).unwrap_or(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR))
            .content_type("text/html; charset=utf-8")
            .body(html)
    }
}

// Define the directory template structure
struct DirectoryTemplate {
    path: String,
    display_path: String,
    directories: Vec<FileEntry>,
    files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileEntry {
    name: String,
    path: String,
    modified: String,
    size: String,
    is_dir: bool,
}

// Add new struct for file preview metadata
#[derive(Debug, Serialize, Clone)]
struct PreviewMetadata {
    name: String,
    size: u64,
    content_type: String,
    extension: String,
    preview_type: PreviewType,
    can_preview: bool,
    thumbnail_available: bool,
}

// Add enum for preview types
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "lowercase")]
enum PreviewType {
    Image,
    Video,
    Audio,
    Document,
    Code,
    Archive,
    Model3D,
    Spreadsheet,
    Presentation,
    Pdf,
    Text,
    Html,
    Binary,
}

// Windows drive information
#[derive(Debug, Clone, Serialize)]
struct DriveInfo {
    letter: String,
    label: String,
    drive_type: DriveType,
    total_space: u64,
    free_space: u64,
    used_space: u64,
    usage_percent: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
enum DriveType {
    Fixed,      // Hard drive
    Removable,  // USB drive
    Network,    // Network drive
    CDRom,      // CD/DVD drive
    Unknown,
}

// Get all available Windows drives
#[cfg(target_os = "windows")]
fn get_windows_drives() -> Vec<DriveInfo> {
    let mut drives = Vec::new();
    
    for letter in b'A'..=b'Z' {
        let drive_letter = (letter as char).to_string();
        let drive_path = format!("{}:\\", drive_letter);
        
        if Path::new(&drive_path).exists() {
            // Get drive space info
            let (total, free) = get_drive_space(&drive_path);
            let used = total.saturating_sub(free);
            let usage_percent = if total > 0 {
                (used as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            
            // Get drive label (simplified - would need Windows API for real label)
            let label = get_drive_label(&drive_letter);
            
            // Determine drive type (simplified)
            let drive_type = determine_drive_type(&drive_letter);
            
            drives.push(DriveInfo {
                letter: drive_letter,
                label,
                drive_type,
                total_space: total,
                free_space: free,
                used_space: used,
                usage_percent,
            });
        }
    }
    
    drives
}

#[cfg(not(target_os = "windows"))]
fn get_windows_drives() -> Vec<DriveInfo> {
    Vec::new()
}

// Get drive space (total and free)
#[cfg(target_os = "windows")]
fn get_drive_space(drive_path: &str) -> (u64, u64) {
    use std::os::windows::fs::MetadataExt;
    
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use winapi::um::fileapi::GetDiskFreeSpaceExW;
    use winapi::um::winnt::ULARGE_INTEGER;

    let wide: Vec<u16> = OsStr::new(drive_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut free_bytes_caller: ULARGE_INTEGER = unsafe { std::mem::zeroed() };
    let mut total_bytes: ULARGE_INTEGER = unsafe { std::mem::zeroed() };
    let mut free_bytes_total: ULARGE_INTEGER = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_caller,
            &mut total_bytes,
            &mut free_bytes_total,
        )
    };

    if ok != 0 {
        let total = unsafe { *total_bytes.QuadPart() };
        let free = unsafe { *free_bytes_caller.QuadPart() };
        (total, free)
    } else {
        (0, 0)
    }
}

#[cfg(not(target_os = "windows"))]
fn get_drive_space(_drive_path: &str) -> (u64, u64) {
    (0, 0)
}

// Get drive label
fn get_drive_label(letter: &str) -> String {
    // Common drive labels
    match letter {
        "C" => "Local Disk".to_string(),
        "D" => "Data".to_string(),
        _ => format!("Drive {}", letter),
    }
}

// Determine drive type
fn determine_drive_type(letter: &str) -> DriveType {
    match letter {
        "C" | "D" => DriveType::Fixed,
        "E" | "F" | "G" | "H" => DriveType::Removable,
        _ => DriveType::Unknown,
    }
}


// Handler for the root path
#[get("/")]
pub async fn index(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> impl Responder {
    // Check authentication
    if !is_authenticated(&req).await {
        return HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish();
    }
    
    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return HttpResponse::Ok()
            .content_type("text/html; charset=utf-8")
            .body(render_disabled_filesystem_page());
    }
    
    // Call stealth functions
    if a1() {
        return HttpResponse::NotFound().finish();
    }
    
    let fs = file_server.lock().await;
    let path = fs.resolve_path(&req);
    
    // On Windows, if path is root "/", show drive browser
    #[cfg(target_os = "windows")]
    {
        if path == "/" || path.is_empty() {
            let drives = get_windows_drives();
            return HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .body(render_drive_browser(&drives));
        }
    }
    
    // Check if path exists
    if let Ok(metadata) = tokio::fs::metadata(&path).await {
        if metadata.is_dir() {
            // Handle directory listing
            return match list_directory(&path).await {
                Ok(listing) => HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(listing),
                Err(_) => fs.error_page(500, "Error reading directory")
            };
        } else {
            // Handle file download
            match NamedFile::open(&path) {
                Ok(file) => {
                    let _filename = Path::new(&path).file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("file");
                    
                    return file
                        .use_last_modified(true)
                        .set_content_disposition(ContentDisposition {
                            disposition: DispositionType::Attachment,
                            parameters: vec![],
                        })
                        .into_response(&req);
                },
                Err(_) => return fs.error_page(404, "File not found")
            }
        }
    } else {
        return fs.error_page(404, "Path not found");
    }
}

// Add authentication check function — now server-side validated (Fix 1.2)
pub(crate) async fn is_authenticated(req: &HttpRequest) -> bool {
    crate::security::authentication::is_session_valid(req).await
}

#[post("/api/admin/toggle-fs")]
pub async fn toggle_fs_handler(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    
    let current = FILESYSTEM_ENABLED.load(Ordering::Relaxed);
    FILESYSTEM_ENABLED.store(!current, Ordering::Relaxed);
    let new_val = !current;
    
    info!("[ADMIN] File system access toggled: {}", new_val);
    
    HttpResponse::Ok().json(serde_json::json!({
        "success": true,
        "enabled": new_val
    }))
}

#[get("/api/admin/fs-status")]
pub async fn get_fs_status_handler(req: HttpRequest) -> impl Responder {
    if !is_authenticated(&req).await {
        return HttpResponse::Unauthorized().body("Unauthorized");
    }
    
    let enabled = FILESYSTEM_ENABLED.load(Ordering::Relaxed);
    HttpResponse::Ok().json(serde_json::json!({
        "enabled": enabled
    }))
}

fn render_disabled_filesystem_page() -> String {
    r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>File System Disabled — Z Stealth</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        :root {
            --primary-color: #6D28D9;
            --primary-dark: #5B21B6;
            --primary-light: #7C3AED;
            --background-color: #0A0B1A;
            --card-background: #1A1B2B;
            --text-primary: #FFFFFF;
            --text-secondary: #94A3B8;
            --border-color: #2D2E3D;
            --warning-color: #f59e0b;
            --glass-bg: rgba(26, 27, 43, 0.7);
            --glass-border: rgba(255, 255, 255, 0.08);
            --shadow-lg: 0 22px 35px -8px rgba(0, 0, 0, 0.55);
        }
        * { margin:0; padding:0; box-sizing:border-box; }
        body {
            font-family: 'Plus Jakarta Sans', system-ui, sans-serif;
            background: var(--background-color);
            color: var(--text-primary);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }
        .navbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1.25rem 2rem;
            background: var(--glass-bg);
            border-bottom: 1px solid var(--glass-border);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            width: 100%;
        }
        .navbar-brand {
            display: flex;
            align-items: center;
            gap: 1.25rem;
            text-decoration: none;
            color: var(--text-primary);
        }
        .navbar-logo {
            height: 40px;
            width: 40px;
            border-radius: 12px;
            background: #000;
            padding: 8px;
        }
        .navbar-title {
            font-weight: 700;
            font-size: 1.25rem;
            letter-spacing: -0.025em;
        }
        .navbar-links {
            display: flex;
            align-items: center;
            gap: 1.5rem;
        }
        .navbar-link {
            color: var(--text-secondary);
            text-decoration: none;
            font-weight: 500;
            font-size: 0.95rem;
            transition: all 0.2s ease;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        .navbar-link:hover, .navbar-link.active {
            color: var(--text-primary);
        }
        .container {
            flex: 1;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 2rem;
        }
        .disabled-card {
            background: var(--card-background);
            border: 1px solid var(--border-color);
            border-radius: 20px;
            padding: 3rem;
            max-width: 500px;
            width: 100%;
            text-align: center;
            box-shadow: var(--shadow-lg);
            border-top: 4px solid var(--warning-color);
        }
        .warning-icon {
            font-size: 4rem;
            color: var(--warning-color);
            margin-bottom: 1.5rem;
            animation: pulse 2s infinite;
        }
        h2 {
            font-size: 1.75rem;
            font-weight: 700;
            margin-bottom: 1rem;
            letter-spacing: -0.02em;
        }
        p {
            color: var(--text-secondary);
            font-size: 1rem;
            line-height: 1.6;
            margin-bottom: 2rem;
        }
        .btn-enable {
            background: linear-gradient(135deg, var(--primary-light), var(--primary-color));
            color: #fff;
            border: none;
            padding: 0.85rem 2rem;
            border-radius: 12px;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            box-shadow: 0 4px 12px rgba(109, 40, 217, 0.3);
        }
        .btn-enable:hover {
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(109, 40, 217, 0.4);
            background: var(--primary-light);
        }
        .btn-enable:active {
            transform: translateY(0);
        }
        @keyframes pulse {
            0% { transform: scale(1); }
            50% { transform: scale(1.05); }
            100% { transform: scale(1); }
        }
    </style>
</head>
<body>
    <nav class="navbar">
        <a href="/?p=/" class="navbar-brand">
            <svg class="navbar-logo" viewBox="0 0 24 24">
                <path fill="currentColor" d="M12,11.5A2.5,2.5 0 0,1 9.5,9A2.5,2.5 0 0,1 12,6.5A2.5,2.5 0 0,1 14.5,9A2.5,2.5 0 0,1 12,11.5M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12A10,10 0 0,0 12,2M12,4A8,8 0 0,1 20,12A8,8 0 0,1 12,20A8,8 0 0,1 4,12A8,8 0 0,1 12,4Z"/>
            </svg>
            <span class="navbar-title">Z Stealth</span>
        </a>
        <div class="navbar-links">
            <a href="/call/new" class="navbar-link" target="_blank"><i class="fas fa-phone"></i> Call</a>
            <a href="/chat" class="navbar-link"><i class="fas fa-comment-dots"></i> Messages</a>
            <a href="/?p=/" class="navbar-link active">Files</a>
            <a href="/admin/shares" class="navbar-link">Shares</a>
        </div>
    </nav>
    <div class="container">
        <div class="disabled-card">
            <div class="warning-icon">
                <i class="fas fa-exclamation-triangle"></i>
            </div>
            <h2>File System Disabled</h2>
            <p>The file system and browsing capabilities have been temporarily deactivated for administrative security. You can re-enable access below.</p>
            <button class="btn-enable" onclick="enableFileSystem()">
                <i class="fas fa-power-off"></i> Enable File System
            </button>
        </div>
    </div>
    <script>
        async function enableFileSystem() {
            try {
                const response = await fetch('/api/admin/toggle-fs', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const result = await response.json();
                if (result.success && result.enabled) {
                    window.location.reload();
                } else {
                    alert('Failed to enable file system. Please try again.');
                }
            } catch (error) {
                console.error('Error:', error);
                alert('Network error trying to enable file system.');
            }
        }
    </script>
</body>
</html>"#.to_string()
}

// List directory contents
async fn list_directory(path: &str) -> Result<String, std::io::Error> {
    let mut directories = Vec::new();
    let mut files = Vec::new();
    
    let entries = fs::read_dir(path)?;
    
    for entry in entries {
        if let Ok(entry) = entry {
            if let Ok(metadata) = entry.metadata() {
                let file_name = entry.file_name().to_string_lossy().to_string();
                let file_path = entry.path().to_string_lossy().to_string();
                let modified = metadata.modified()
                    .map(|time| {
                        let dt = chrono::DateTime::<chrono::Local>::from(time);
                        dt.format("%Y-%m-%d %H:%M:%S").to_string()
                    })
                    .unwrap_or_else(|_| "Unknown".to_string());
                
                let size = if metadata.is_file() {
                    let bytes = metadata.len();
                    if bytes >= 1_048_576 {
                        format!("{:.2} MB", bytes as f64 / 1_048_576.0)
                    } else {
                        format!("{:.2} KB", bytes as f64 / 1_024.0)
                    }
                } else {
                    "Dir".to_string()
                };
                
                let entry = FileEntry {
                    name: file_name,
                    path: file_path,
                    modified,
                    size,
                    is_dir: metadata.is_dir(),
                };
                
                if metadata.is_dir() {
                    directories.push(entry);
                } else {
                    files.push(entry);
                }
            }
        }
    }
    
    // Sort directories by name
    directories.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    
    // Sort files by modified date (newest first)
    files.sort_by(|a, b| b.modified.cmp(&a.modified));
    
    let display_path = if path == "/" { "Root".to_string() } else { path.to_string() };
    
    // Generate HTML using Askama template
    let template = DirectoryTemplate {
        path: path.to_string(),
        display_path,
        directories,
        files,
    };
    
    Ok(render_directory_template(&template))
}

// Add function to determine preview type
fn get_preview_type(ext: &str, content_type: &str) -> PreviewType {
    match ext {
        // Images
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "svg" | "bmp" | "ico" | "tiff" | "heic" | "raw" | "cr2" | "nef" => PreviewType::Image,
        
        // Videos
        "mp4" | "webm" | "mov" | "avi" | "mkv" | "flv" | "wmv" | "m4v" | "3gp" | "ogv" | "mpeg" | "mpg" => PreviewType::Video,
        
        // Audio
        "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "wma" | "aiff" | "opus" => PreviewType::Audio,
        
        // Documents
        "doc" | "docx" | "odt" | "rtf" | "pages" => PreviewType::Document,
        
        // Spreadsheets
        "xls" | "xlsx" | "ods" | "csv" | "numbers" => PreviewType::Spreadsheet,
        
        // Presentations
        "ppt" | "pptx" | "odp" | "key" => PreviewType::Presentation,
        
        // Code and text files
        "txt" | "md" | "markdown" | "rst" | "log" => PreviewType::Text,
        "js" | "py" | "rs" | "c" | "cpp" | "h" | "java" | "go" | "rb" | "php" | "ts" | "jsx" | "tsx" | 
        "vue" | "sh" | "bash" | "zsh" | "fish" | "css" | "scss" | "less" | "sass" | 
        "xml" | "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "cfg" | "sql" | "graphql" | "swift" |
        "kt" | "kts" | "gradle" | "m" | "mm" | "cs" | "fs" | "fsx" | "pl" | "r" | "dart" | "lua" => PreviewType::Code,
        
        // HTML pages (special dual-mode)
        "html" | "htm" => PreviewType::Html,
        
        // PDFs
        "pdf" => PreviewType::Pdf,
        
        // Archives
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" => PreviewType::Archive,
        
        // 3D Models
        "obj" | "stl" | "fbx" | "gltf" | "glb" | "3ds" | "blend" => PreviewType::Model3D,
        
        // Default to Binary for unknown types
        _ => {
            if content_type.starts_with("text/") {
                PreviewType::Text
            } else {
                PreviewType::Binary
            }
        }
    }
}

// Add function to check if file can be previewed
fn can_preview(preview_type: &PreviewType, size: u64) -> bool {
    match preview_type {
        PreviewType::Image => size < 50 * 1024 * 1024, // 50MB limit for images
        PreviewType::Video => size < 1500 * 1024 * 1024, // 1500MB limit for videos
        PreviewType::Audio => size < 100 * 1024 * 1024, // 100MB limit for audio
        PreviewType::Document | PreviewType::Spreadsheet | PreviewType::Presentation => size < 25 * 1024 * 1024, // 25MB limit for office docs
        PreviewType::Code | PreviewType::Text | PreviewType::Html => size < 10 * 1024 * 1024, // 10MB limit for text/code/HTML files
        PreviewType::Pdf => size < 100 * 1024 * 1024, // 100MB limit for PDFs
        PreviewType::Model3D => size < 50 * 1024 * 1024, // 50MB limit for 3D models
        _ => false,
    }
}

// Handler for file preview
#[get("/preview")]
pub async fn preview(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req).await {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return Ok(HttpResponse::Forbidden().body("File system access is disabled"));
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(file_path) = params.get("p") {
        if file_path.is_empty() || file_path.ends_with('/') {
            return Ok(fs.error_page(400, "Invalid file path"));
        }
        
        // Check if file exists and get metadata
        let metadata = match tokio::fs::metadata(file_path).await {
            Ok(m) => m,
            Err(_) => return Ok(fs.error_page(404, "File not found")),
        };
        
        // Get file extension and content type
        let extension = Path::new(file_path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .unwrap_or_default();
            
        let content_type = get_content_type(file_path);
        let preview_type = get_preview_type(&extension, &content_type);
        let can_preview = can_preview(&preview_type, metadata.len());
        
        // Create preview metadata
        let preview_metadata = PreviewMetadata {
            name: Path::new(file_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string(),
            size: metadata.len(),
            content_type: content_type.clone(),
            extension,
            preview_type: preview_type.clone(),
            can_preview,
            thumbnail_available: matches!(preview_type, PreviewType::Image | PreviewType::Video),
        };
        
        // If preview is not possible, show info page with download option
        if !can_preview {
                    return Ok(HttpResponse::Ok()
                .content_type("text/html; charset=utf-8")
                .body(render_preview_info_page(&preview_metadata, file_path)));
        }
        
        // Handle preview based on type
        match preview_type {
            PreviewType::Image => {
                // Serve image directly with proper content type
                let file = File::open(file_path).await?;
                
                Ok(HttpResponse::Ok()
                        .content_type(content_type)
                        .append_header(("Content-Disposition", "inline"))
                    .streaming(ReaderStream::new(file)))
            },
            
            PreviewType::Video => {
                // For videos, create a page with video.js player
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_video_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Audio => {
                // For audio, create a page with audio.js player
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_audio_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Document | PreviewType::Spreadsheet | PreviewType::Presentation => {
                // For office documents, use Office Online viewer or Google Docs viewer
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_office_preview_page(&preview_metadata, file_path)))
            },
            
            PreviewType::Code | PreviewType::Text => {
                // For code and text files, show syntax-highlighted preview
                let mut file = File::open(file_path).await?;
                
                let mut content = Vec::new();
                if let Err(_) = file.read_to_end(&mut content).await {
                    return Ok(fs.error_page(500, "Error reading file"));
                }
                
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_code_preview_page(&preview_metadata, &content)))
            },
            
            PreviewType::Html => {
                // For HTML, serve our dual-mode preview page
                let mut file = File::open(file_path).await?;
                
                let mut content = Vec::new();
                if let Err(_) = file.read_to_end(&mut content).await {
                    return Ok(fs.error_page(500, "Error reading file"));
                }
                
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_html_preview_page(&preview_metadata, file_path, &content)))
            },
            
            PreviewType::Pdf => {
                // For PDFs, use PDF.js viewer
                let mut file = File::open(file_path).await?;
                
                let mut content = Vec::new();
                if let Err(_) = file.read_to_end(&mut content).await {
                    return Ok(fs.error_page(500, "Error reading file"));
                }
                
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_pdf_preview_page(&preview_metadata, file_path, &content)))
            },
            
            PreviewType::Model3D => {
                // For 3D models, use Three.js viewer
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_3d_preview_page(&preview_metadata, file_path)))
            },
            
            _ => {
                // For other types, show info page with download option
                Ok(HttpResponse::Ok()
                    .content_type("text/html; charset=utf-8")
                    .body(render_preview_info_page(&preview_metadata, file_path)))
            }
        }
    } else {
        Ok(fs.error_page(400, "No file specified"))
    }
}

// Handler for folder download
#[get("/download_folder")]
pub async fn download_folder(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req).await {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return Ok(HttpResponse::Forbidden().body("File system access is disabled"));
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(folder_path) = params.get("p") {
        let path = Path::new(folder_path);
        if !path.exists() || !path.is_dir() {
            return Ok(fs.error_page(404, "Folder not found"));
        }
        
        let folder_name = path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("folder");
        
        // Generate zip file with directory contents
        let mut buffer = Vec::new();
        
        {
            let cursor = Cursor::new(&mut buffer);
            let mut zip = ZipWriter::new(cursor);
            
            // Set options
            let options = FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o755);
            
            // Walk through the directory and add files to zip
            match create_zip_from_dir(path, &mut zip, folder_path, options) {
                Ok(_) => {},
                Err(_) => return Ok(fs.error_page(500, "Failed to create zip file"))
            }
            
            // Finish the zip file
            match zip.finish() {
                Ok(_) => {},
                Err(_) => return Ok(fs.error_page(500, "Failed to finalize zip file"))
            }
        }
        
        // Return the zip file
        Ok(HttpResponse::Ok()
            .content_type("application/zip")
            .append_header((
                "Content-Disposition", 
                format!("attachment; filename=\"{}.zip\"", folder_name)
            ))
            .body(buffer))
    } else {
        Ok(fs.error_page(400, "No folder specified"))
    }
}

// Create zip file from directory
fn create_zip_from_dir<W: Write + std::io::Seek>(
    dir: &Path,
    zip: &mut ZipWriter<W>,
    base_path: &str,
    options: FileOptions
) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = path.strip_prefix(Path::new(base_path))
            .unwrap_or(&path)
            .to_string_lossy();
        
        if path.is_file() {
            zip.start_file(name.to_string(), options)?;
            let mut file = std::fs::File::open(path)?;
            let mut buffer = Vec::new();
            file.read_to_end(&mut buffer)?;
            zip.write_all(&buffer)?;
        } else if path.is_dir() {
            zip.add_directory(name.to_string(), options)?;
            create_zip_from_dir(&path, zip, base_path, options)?;
        }
    }
    
    Ok(())
}

// Handler for file upload
#[post("/")]
pub async fn upload_files(
    req: HttpRequest,
    payload: Multipart,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req).await {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return Ok(HttpResponse::Forbidden().body("File system access is disabled"));
    }

    let fs = file_server.lock().await;
    let path = fs.resolve_path(&req);
    
    // Make sure the directory exists
    if let Err(_) = create_dir_all(&path).await {
        return Ok(fs.error_page(500, "Failed to create directory"));
    }
    
    // Process the multipart form
    let _config = Config::new();
    let mut multipart = payload;
    
    while let Some(item) = multipart.next().await {
        let mut field = match item {
            Ok(f) => f,
            Err(e) => {
                error!("Field error: {}", e);
                continue;
            }
        };
        
        let content_disposition = field.content_disposition();
        let filename = match content_disposition.get_filename() {
            Some(name) => sanitize_filename::sanitize(name),
            None => continue,
        };
        
        let filepath = Path::new(&path).join(&filename);
        
        // Create the file
        let mut file = match tokio::fs::File::create(&filepath).await {
            Ok(f) => f,
            Err(e) => {
                error!("Failed to create file: {}", e);
                continue;
            }
        };
        
        // Stream chunks directly to disk — no Vec<u8> accumulation (FIX 3.2)
        while let Some(chunk) = field.next().await {
            let data = match chunk {
                Ok(d) => d,
                Err(e) => {
                    error!("Error reading chunk: {}", e);
                    return Ok(fs.error_page(500, "Upload failed: error reading data"));
                }
            };
            if let Err(e) = file.write_all(&data).await {
                error!("Error writing chunk: {}", e);
                return Ok(fs.error_page(500, "Upload failed: error writing chunk"));
            }
        }
        let _ = file.flush().await;

        // ── DLP Scan (on-disk, after streaming complete) ─────────────────────
        if let Ok(disk_bytes) = tokio::fs::read(&filepath).await {
            if let Err(violation) = crate::security::dlp::scan(&disk_bytes) {
                warn!("[UPLOAD] DLP blocked file '{}': {}", filename, violation);
                let _ = tokio::fs::remove_file(&filepath).await;
                return Ok(HttpResponse::Forbidden()
                    .content_type("text/plain")
                    .body(format!(
                        "Upload blocked: classified content detected in '{}'. {}",
                        filename, violation
                    )));
            }
        }
    }
    
    // Redirect back to the directory page
    Ok(HttpResponse::SeeOther()
        .append_header(("Location", format!("/?p={}", urlencoding::encode(&path))))
        .finish())
}

#[derive(serde::Deserialize)]
pub struct MkdirRequest {
    pub path: String,
    pub name: String,
}

/// Create a new directory
#[post("/mkdir")]
pub async fn mkdir(
    req: HttpRequest,
    body: web::Json<MkdirRequest>,
) -> Result<HttpResponse, Error> {
    if !is_authenticated(&req).await {
        return Ok(HttpResponse::Unauthorized().body("Login required"));
    }

    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return Ok(HttpResponse::Forbidden().body("File system access is disabled"));
    }

    // Sanitize name — no slashes or traversal
    let name = sanitize_filename::sanitize(&body.name);
    if name.is_empty() {
        return Ok(HttpResponse::BadRequest().body("Invalid folder name"));
    }

    let parent = std::path::Path::new(&body.path);
    if !parent.exists() || !parent.is_dir() {
        return Ok(HttpResponse::BadRequest().body("Parent path is not a valid directory"));
    }

    let new_dir = parent.join(&name);

    // Prevent traversal outside parent
    let canonical_parent = parent.canonicalize()?;
    if new_dir.exists() {
        return Ok(HttpResponse::Conflict().body("Folder already exists"));
    }

    // Ensure new_dir is child of parent (basic traversal guard)
    let canonical_new = new_dir.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    if canonical_new != canonical_parent {
        return Ok(HttpResponse::BadRequest().body("Invalid folder name"));
    }

    tokio::fs::create_dir(&new_dir).await?;
    Ok(HttpResponse::Ok().body("created"))
}

// Get content type based on file extension
fn get_content_type(filename: &str) -> String {
    let mime = from_path(filename).first_or_octet_stream();
    mime.to_string()
}

// Render Windows drive browser
fn render_drive_browser(drives: &[DriveInfo]) -> String {
    let mut drives_html = String::new();
    
    for drive in drives {
        // SVG icons for each drive type
        let drive_icon_svg = match drive.drive_type {
            DriveType::Fixed => r#"<svg viewBox="0 0 24 24" fill="currentColor" class="drive-icon-svg"><path d="M6 2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm0 2v16h12V4H6zm2 2h8v2H8V6zm0 4h8v2H8v-2zm0 4h5v2H8v-2z"/></svg>"#,
            DriveType::Removable => r#"<svg viewBox="0 0 24 24" fill="currentColor" class="drive-icon-svg"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8zm0-12.5c-2.49 0-4.5 2.01-4.5 4.5s2.01 4.5 4.5 4.5 4.5-2.01 4.5-4.5-2.01-4.5-4.5-4.5z"/></svg>"#,
            DriveType::Network => r#"<svg viewBox="0 0 24 24" fill="currentColor" class="drive-icon-svg"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/></svg>"#,
            DriveType::CDRom => r#"<svg viewBox="0 0 24 24" fill="currentColor" class="drive-icon-svg"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm0 18c-4.41 0-8-3.59-8-8s3.59-8 8-8 8 3.59 8 8-3.59 8-8 8zm0-6c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2z"/></svg>"#,
            DriveType::Unknown => r#"<svg viewBox="0 0 24 24" fill="currentColor" class="drive-icon-svg"><path d="M20 6h-8l-2-2H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2zm0 12H4V8h16v10z"/></svg>"#,
        };
        
        let drive_type_label = match drive.drive_type {
            DriveType::Fixed => "Local Disk",
            DriveType::Removable => "Removable",
            DriveType::Network => "Network",
            DriveType::CDRom => "CD/DVD",
            DriveType::Unknown => "Storage",
        };
        
        let total_gb = drive.total_space as f64 / 1_073_741_824.0;
        let free_gb = drive.free_space as f64 / 1_073_741_824.0;
        
        // Determine bar color based on usage
        let bar_class = if drive.usage_percent > 90.0 {
            "bar-critical"
        } else if drive.usage_percent > 75.0 {
            "bar-warning"
        } else {
            "bar-normal"
        };
        
        drives_html.push_str(&format!(r#"
            <div class="drive-card">
                <div class="drive-badge">{}</div>
                <div class="drive-header">
                    <div class="drive-icon-container">
                        {}
                    </div>
                    <div class="drive-details">
                        <h3 class="drive-name">{} ({}:)</h3>
                        <p class="drive-type">{}</p>
                    </div>
                </div>
                <div class="drive-storage">
                    <div class="storage-bar">
                        <div class="storage-bar-fill {}" style="width: {:.1}%"></div>
                    </div>
                    <div class="storage-info">
                        <span class="storage-free">{:.1} GB free</span>
                        <span class="storage-total">{:.1} GB total</span>
                    </div>
                </div>
                <a href="/?p={}:/" class="drive-open-btn">
                    <span>Open</span>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="btn-arrow">
                        <path d="M5 12h14M12 5l7 7-7 7"/>
                    </svg>
                </a>
            </div>
        "#, 
        drive.letter,
        drive_icon_svg, 
        drive.label, 
        drive.letter, 
        drive_type_label,
        bar_class,
        drive.usage_percent, 
        free_gb, 
        total_gb, 
        drive.letter
        ));
    }
    
    format!(r#"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>This PC - Z Stealth File Explorer</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'><path fill='%236D28D9' d='M6 2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z'/></svg>">
    <style>
        :root {{
            --primary-color: #6D28D9;
            --primary-dark: #5B21B6;
            --primary-light: #7C3AED;
            --secondary-color: #7C3AED;
            --background-color: #0A0B1A;
            --card-background: #1A1B2B;
            --card-background-alt: #14151F;
            --text-primary: #FFFFFF;
            --text-secondary: #94A3B8;
            --border-color: #2D2E3D;
            --border-color-light: #3A3B4F;
            --success-color: #22c55e;
            --warning-color: #f59e0b;
            --error-color: #EF4444;
            --gradient-start: #6D28D9;
            --gradient-end: #7C3AED;
            --glass-bg: rgba(26, 27, 43, 0.7);
            --glass-border: rgba(255, 255, 255, 0.08);
            --shadow-md: 0 6px 12px -2px rgba(0, 0, 0, 0.45);
            --shadow-lg: 0 22px 35px -8px rgba(0, 0, 0, 0.55);
            --shadow-xl: 0 30px 50px -12px rgba(0, 0, 0, 0.65);
        }}

        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: 'Plus Jakarta Sans', 'Inter', system-ui, -apple-system, sans-serif;
            background: var(--background-color);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
            position: relative;
            overflow-x: hidden;
        }}

        /* Starfield background */
        @keyframes twinkle {{
            0%, 100% {{ opacity: 0.2; transform: scale(0.8); }}
            50% {{ opacity: 1; transform: scale(1.1); }}
        }}

        body::before {{
            content: '';
            position: fixed;
            inset: 0;
            background-image:
                radial-gradient(1px 1px at 10% 20%, rgba(255,255,255,0.8) 50%, transparent 50%),
                radial-gradient(2px 2px at 30% 80%, rgba(255,255,255,0.6) 50%, transparent 50%),
                radial-gradient(1.5px 1.5px at 80% 30%, rgba(255,255,255,0.7) 50%, transparent 50%),
                radial-gradient(2px 2px at 60% 60%, rgba(124, 58, 237, 0.6) 50%, transparent 50%),
                radial-gradient(1px 1px at 25% 50%, rgba(255,255,255,0.6) 50%, transparent 50%);
            background-repeat: repeat;
            animation: twinkle 4s infinite;
            opacity: 0.25;
            z-index: 0;
            pointer-events: none;
        }}

        body::after {{
            content: '';
            position: fixed;
            inset: 0;
            background: radial-gradient(circle at 50% 30%, rgba(124,58,237,0.12), transparent 55%),
                        radial-gradient(circle at 10% 80%, rgba(109,40,217,0.08), transparent 40%);
            z-index: 0;
            pointer-events: none;
        }}

        .container {{
            max-width: 1280px;
            margin: 0 auto;
            padding: 2rem;
            position: relative;
            z-index: 2;
            animation: fadeIn 0.5s ease-out;
        }}

        @keyframes fadeIn {{
            from {{ opacity: 0; transform: translateY(10px); }}
            to {{ opacity: 1; transform: translateY(0); }}
        }}

        /* Header */
        .header {{
            background: linear-gradient(135deg, var(--gradient-start), var(--gradient-end));
            padding: 2.5rem;
            border-radius: 1.5rem;
            margin-bottom: 2rem;
            box-shadow: var(--shadow-xl);
            display: flex;
            align-items: center;
            gap: 1.5rem;
            position: relative;
            overflow: hidden;
        }}

        .header::before {{
            content: '';
            position: absolute;
            inset: 0;
            background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%23ffffff15' d='M6 2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z'/%3E%3C/svg%3E") repeat;
            opacity: 0.1;
        }}

        .header-icon {{
            width: 64px;
            height: 64px;
            background: white;
            padding: 1rem;
            border-radius: 1.25rem;
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 8px 16px -4px rgba(0, 0, 0, 0.2);
            flex-shrink: 0;
        }}

        .header-icon svg {{
            width: 36px;
            height: 36px;
            color: var(--primary-color);
        }}

        .header-content {{
            z-index: 1;
        }}

        .header-title {{
            font-size: 2rem;
            font-weight: 700;
            color: white;
            margin-bottom: 0.25rem;
            letter-spacing: -0.02em;
        }}

        .header-subtitle {{
            color: rgba(255, 255, 255, 0.85);
            font-size: 1rem;
        }}

        /* Stats */
        .stats-bar {{
            display: flex;
            gap: 1.5rem;
            margin-bottom: 2rem;
        }}

        .stat-card {{
            flex: 1;
            background: var(--card-background);
            border: 1px solid var(--border-color);
            border-radius: 1rem;
            padding: 1.5rem;
            text-align: center;
            transition: all 0.3s ease;
        }}

        .stat-card:hover {{
            border-color: var(--primary-color);
            transform: translateY(-2px);
            box-shadow: var(--shadow-md);
        }}

        .stat-value {{
            font-size: 2.5rem;
            font-weight: 700;
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 0.25rem;
        }}

        .stat-label {{
            font-size: 0.9rem;
            color: var(--text-secondary);
        }}

        /* Drives Grid */
        .drives-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
            gap: 1.5rem;
        }}

        .drive-card {{
            background: var(--card-background);
            border: 1px solid var(--border-color);
            border-radius: 1.25rem;
            padding: 1.5rem;
            transition: all 0.4s cubic-bezier(0.19, 1, 0.22, 1);
            position: relative;
            overflow: hidden;
        }}

        .drive-card::before {{
            content: '';
            position: absolute;
            inset: 0;
            background: linear-gradient(135deg, var(--gradient-start), var(--gradient-end));
            opacity: 0;
            transition: opacity 0.3s ease;
        }}

        .drive-card:hover {{
            transform: translateY(-6px);
            border-color: var(--primary-color);
            box-shadow: var(--shadow-xl);
        }}

        .drive-card:hover::before {{
            opacity: 0.05;
        }}

        .drive-badge {{
            position: absolute;
            top: 1rem;
            right: 1rem;
            background: linear-gradient(135deg, var(--gradient-start), var(--gradient-end));
            color: white;
            font-size: 0.75rem;
            font-weight: 700;
            padding: 0.375rem 0.75rem;
            border-radius: 0.5rem;
            letter-spacing: 0.5px;
            z-index: 1;
        }}

        .drive-header {{
            display: flex;
            align-items: center;
            gap: 1rem;
            margin-bottom: 1.25rem;
            position: relative;
            z-index: 1;
        }}

        .drive-icon-container {{
            width: 56px;
            height: 56px;
            background: var(--background-color);
            border-radius: 1rem;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            transition: all 0.3s ease;
            box-shadow: 0 4px 8px rgba(0, 0, 0, 0.15);
        }}

        .drive-card:hover .drive-icon-container {{
            transform: scale(1.08) rotate(4deg);
            box-shadow: 0 10px 18px rgba(124, 58, 237, 0.35);
        }}

        .drive-icon-svg {{
            width: 28px;
            height: 28px;
            color: var(--primary-color);
        }}

        .drive-details {{
            flex: 1;
        }}

        .drive-name {{
            font-size: 1.125rem;
            font-weight: 600;
            color: var(--text-primary);
            margin-bottom: 0.125rem;
        }}

        .drive-type {{
            font-size: 0.8125rem;
            color: var(--text-secondary);
        }}

        .drive-storage {{
            margin-bottom: 1.25rem;
            position: relative;
            z-index: 1;
        }}

        .storage-bar {{
            width: 100%;
            height: 8px;
            background: var(--background-color);
            border-radius: 4px;
            overflow: hidden;
            margin-bottom: 0.75rem;
        }}

        .storage-bar-fill {{
            height: 100%;
            border-radius: 4px;
            transition: width 0.5s ease;
        }}

        .storage-bar-fill.bar-normal {{
            background: linear-gradient(90deg, var(--primary-color), var(--secondary-color));
        }}

        .storage-bar-fill.bar-warning {{
            background: linear-gradient(90deg, var(--warning-color), #fbbf24);
        }}

        .storage-bar-fill.bar-critical {{
            background: linear-gradient(90deg, var(--error-color), #f87171);
        }}

        .storage-info {{
            display: flex;
            justify-content: space-between;
            font-size: 0.8125rem;
        }}

        .storage-free {{
            color: var(--primary-light);
            font-weight: 500;
        }}

        .storage-total {{
            color: var(--text-secondary);
        }}

        .drive-open-btn {{
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
            width: 100%;
            padding: 0.875rem;
            background: linear-gradient(135deg, var(--gradient-start), var(--gradient-end));
            color: white;
            text-decoration: none;
            border-radius: 0.75rem;
            font-weight: 600;
            font-size: 0.9375rem;
            transition: all 0.3s ease;
            position: relative;
            z-index: 1;
        }}

        .drive-open-btn:hover {{
            transform: translateY(-2px);
            box-shadow: 0 8px 16px rgba(109, 40, 217, 0.4);
        }}

        .btn-arrow {{
            width: 18px;
            height: 18px;
            transition: transform 0.3s ease;
        }}

        .drive-open-btn:hover .btn-arrow {{
            transform: translateX(4px);
        }}

        /* Responsive */
        @media (max-width: 768px) {{
            .container {{
                padding: 1rem;
            }}

            .header {{
                padding: 1.5rem;
                flex-direction: column;
                text-align: center;
            }}

            .header-icon {{
                width: 56px;
                height: 56px;
            }}

            .header-title {{
                font-size: 1.5rem;
            }}

            .stats-bar {{
                flex-direction: column;
                gap: 1rem;
            }}

            .drives-grid {{
                grid-template-columns: 1fr;
            }}
        }}

        /* Enhanced Navigation Bar */
        .navbar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 1.25rem 2rem;
            background: var(--glass-bg);
            border-bottom: 1px solid var(--glass-border);
            box-shadow: var(--shadow-lg);
            position: sticky;
            top: 0;
            z-index: 100;
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            transition: all 0.3s ease;
            margin-bottom: 2rem;
            border-radius: 1rem;
            border: 1px solid var(--glass-border);
        }}
        
        .navbar:hover {{
            box-shadow: var(--shadow-xl);
            background: var(--card-background);
        }}

        .nav-controls {{
            display: flex;
            align-items: center;
            gap: 0.5rem;
            background: rgba(0, 0, 0, 0.25);
            padding: 0.25rem 0.5rem;
            border-radius: 0.75rem;
            border: 1px solid var(--border-color);
        }}

        .nav-btn {{
            background: transparent;
            border: none;
            color: var(--text-secondary);
            font-size: 0.95rem;
            cursor: pointer;
            padding: 0.4rem 0.6rem;
            border-radius: 0.5rem;
            display: flex;
            align-items: center;
            justify-content: center;
            transition: all 0.2s ease;
            text-decoration: none;
        }}

        .nav-btn:hover {{
            color: var(--text-primary);
            background: rgba(255, 255, 255, 0.08);
        }}
        
        .navbar-brand {{
            display: flex;
            align-items: center;
            gap: 1.25rem;
            text-decoration: none;
            color: var(--text-primary);
            transition: all 0.3s ease;
        }}
        
        .navbar-brand:hover {{
            transform: translateX(3px);
        }}
        
        .navbar-logo {{
            height: 40px;
            width: 40px;
            border-radius: 12px;
            background: var(--background-color);
            padding: 8px;
            box-shadow: var(--shadow-md);
            transition: all 0.3s ease;
            color: var(--primary-color);
        }}
        
        .navbar-brand:hover .navbar-logo {{
            transform: rotate(5deg) scale(1.1);
            box-shadow: var(--shadow-lg);
        }}
        
        .navbar-title {{
            font-size: 1.5rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }}
        
        .navbar-links {{
            display: flex;
            gap: 1.75rem;
            align-items: center;
        }}

        /* ── Hamburger Menu (mobile) ── */
        .hamburger-btn {{
            display: none;
            background: transparent;
            border: 1px solid var(--border-color);
            border-radius: 0.5rem;
            color: var(--text-secondary);
            cursor: pointer;
            width: 44px;
            height: 44px;
            align-items: center;
            justify-content: center;
            font-size: 1.1rem;
            touch-action: manipulation;
            -webkit-tap-highlight-color: transparent;
            transition: all 0.2s;
        }}
        .hamburger-btn:hover, .hamburger-btn:focus-visible {{
            background: rgba(109,40,217,0.15);
            border-color: var(--primary-color);
            color: var(--primary-color);
        }}
        .navbar-links.mobile-open {{
            display: flex !important;
        }}
        
        .navbar-link {{
            color: var(--text-secondary);
            text-decoration: none;
            font-weight: 500;
            font-size: 1rem;
            transition: all 0.3s ease;
            padding: 0.75rem 1rem;
            border-radius: 0.75rem;
            position: relative;
            /* Accessibility: minimum 44px touch target */
            min-height: 44px;
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            touch-action: manipulation;
            -webkit-tap-highlight-color: transparent;
        }}

        .btn-logout {{
            background: transparent;
            border: none;
            cursor: pointer;
            font-family: inherit;
        }}
        
        .navbar-link:hover {{
            color: var(--primary-color);
            background: rgba(109, 40, 217, 0.14);
            transform: translateY(-2px);
        }}
        
        .navbar-link.active {{
            color: var(--primary-color);
            font-weight: 600;
            background: rgba(109, 40, 217, 0.2);
        }}
        
        .navbar-link.active::after {{
            content: '';
            position: absolute;
            bottom: -2px;
            left: 1rem;
            right: 1rem;
            height: 2px;
            background: linear-gradient(90deg, var(--primary-color), var(--secondary-color));
            border-radius: 2px;
        }}

        /* Responsive Design Navbar */
        @media (max-width: 768px) {{
            .navbar {{
                padding: 0.75rem 1rem;
                flex-wrap: wrap;
                gap: 0.75rem;
                justify-content: space-between;
            }}
            
            /* Show hamburger, hide full nav links */
            .hamburger-btn {{ display: flex; order: 2; }}

            .navbar-brand {{
                order: 1;
            }}

            /* Mobile nav: vertical dropdown */
            .navbar-links {{
                display: none;
                order: 3;
                width: 100%;
                flex-direction: column;
                gap: 0.25rem;
                background: var(--card-background);
                border: 1px solid var(--border-color);
                border-radius: 0.75rem;
                padding: 0.5rem;
                margin-top: 0.25rem;
            }}
            
            .navbar-link {{
                padding: 0.65rem 0.85rem;
                font-size: 0.9rem;
                width: 100%;
                min-height: 48px;
                border-radius: 0.5rem;
            }}

            .nav-controls {{
                order: 4;
                width: 100%;
                justify-content: center;
                margin-top: 0.25rem;
            }}
            
            .navbar-title {{
                font-size: 1.25rem;
            }}
        }}

        @media (max-width: 480px) {{
            .navbar {{
                padding: 0.5rem 0.75rem;
                gap: 0.5rem;
            }}
            
            .navbar-logo {{
                width: 32px;
                height: 32px;
                padding: 6px;
            }}
            
            .navbar-title {{
                font-size: 1.125rem;
            }}
            
            .navbar-links {{
                gap: 0.25rem;
            }}
            
            .navbar-link {{
                padding: 0.3rem 0.5rem;
                font-size: 0.8rem;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Modern Navbar -->
        <nav class="navbar">
            <a href="/?p=/" class="navbar-brand">
                <svg class="navbar-logo" viewBox="0 0 24 24">
                    <path fill="currentColor" d="M12,11.5A2.5,2.5 0 0,1 9.5,9A2.5,2.5 0 0,1 12,6.5A2.5,2.5 0 0,1 14.5,9A2.5,2.5 0 0,1 12,11.5M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12A10,10 0 0,0 12,2M12,4A8,8 0 0,1 20,12A8,8 0 0,1 12,20A8,8 0 0,1 4,12A8,8 0 0,1 12,4Z"/>
                </svg>
                <span class="navbar-title">Z Stealth</span>
            </a>
            
            <!-- Navbar Middle Section: Back, Forward, Home Controls -->
            <div class="nav-controls">
                <button id="navBack" class="nav-btn" title="Go Back">
                    <svg viewBox="0 0 24 24" style="width:18px;height:18px;"><path fill="currentColor" d="M15.41,16.58L10.83,12L15.41,7.41L14,6L8,12L14,18L15.41,16.58Z"/></svg>
                </button>
                <button id="navForward" class="nav-btn" title="Go Forward">
                    <svg viewBox="0 0 24 24" style="width:18px;height:18px;"><path fill="currentColor" d="M8.59,16.58L13.17,12L8.59,7.41L10,6L16,12L10,18L8.59,16.58Z"/></svg>
                </button>
                <a href="/?p=/" class="nav-btn" title="Home Folder">
                    <svg viewBox="0 0 24 24" style="width:18px;height:18px;"><path fill="currentColor" d="M10,20V14H14V20H19V12H22L12,3L2,12H5V20H10Z"/></svg>
                </a>
            </div>

            <!-- Navbar Right Section: Navigation Links & Logout -->
            <!-- Hamburger button (mobile only) -->
            <button class="hamburger-btn" id="hamburgerBtn" aria-label="Toggle navigation menu" aria-expanded="false" aria-controls="navbarLinks">
                <i class="fas fa-bars" aria-hidden="true"></i>
            </button>
            <div class="navbar-links" id="navbarLinks" role="navigation" aria-label="Main navigation">
                <a href="/call/new" class="navbar-link" target="_blank" title="Start a secure audio/video call"><i class="fas fa-phone"></i> Call</a>
                <a href="/chat" class="navbar-link" title="Secure Encrypted Messaging — WhatsApp style"><i class="fas fa-comment-dots"></i> Messages</a>
                <a href="/?p=/" class="navbar-link active">Files</a>
                <a href="/admin/shares" class="navbar-link">Shares</a>
                <button onclick="logout()" class="navbar-link btn-logout">Logout</button>
            </div>
        </nav>

        <div class="header">
            <div class="header-icon">
                <svg viewBox="0 0 24 24" fill="currentColor">
                    <path d="M4 6h16v2H4zm0 4h16v2H4zm0 4h10v2H4zm12 0h4v2h-4zm-8 4h12v2H8z"/>
                </svg>
            </div>
            <div class="header-content">
                <h1 class="header-title">This PC</h1>
                <p class="header-subtitle">Browse all available drives and storage devices</p>
            </div>
        </div>

        <div class="stats-bar">
            <div class="stat-card">
                <div class="stat-value">{}</div>
                <div class="stat-label">Available Drives</div>
            </div>
        </div>

        <div class="drives-grid">
            {}
        </div>
    </div>

    <script>
        document.addEventListener('DOMContentLoaded', function() {{
            var navBack = document.getElementById('navBack');
            var navForward = document.getElementById('navForward');
            if (navBack) {{
                navBack.addEventListener('click', function() {{
                    window.history.back();
                }});
            }}
            if (navForward) {{
                navForward.addEventListener('click', function() {{
                    window.history.forward();
                }});
            }}
            
            // Hamburger menu toggle
            var hamburgerBtn = document.getElementById('hamburgerBtn');
            var navbarLinks = document.getElementById('navbarLinks');
            
            if (hamburgerBtn && navbarLinks) {{
                hamburgerBtn.addEventListener('click', function(e) {{
                    e.stopPropagation();
                    var isOpen = navbarLinks.classList.contains('mobile-open');
                    if (isOpen) {{
                        navbarLinks.classList.remove('mobile-open');
                        hamburgerBtn.setAttribute('aria-expanded', 'false');
                    }} else {{
                        navbarLinks.classList.add('mobile-open');
                        hamburgerBtn.setAttribute('aria-expanded', 'true');
                    }}
                }});
                
                // Close menu when clicking outside
                document.addEventListener('click', function(e) {{
                    if (navbarLinks.classList.contains('mobile-open') && !navbarLinks.contains(e.target) && e.target !== hamburgerBtn) {{
                        navbarLinks.classList.remove('mobile-open');
                        hamburgerBtn.setAttribute('aria-expanded', 'false');
                    }}
                }});
            }}
        }});
        window.logout = function() {{
            document.cookie = "ztl_session=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;";
            window.location.href = "/login";
        }};
    </script>
</body>
</html>
    "#, drives.len(), drives_html)
}



// Function to render the directory template (manually since we're using a modified version of Askama)

fn render_directory_template(template: &DirectoryTemplate) -> String {
    // Create a human-readable path for display
    let decoded_path = urlencoding::decode(&template.display_path).unwrap_or_else(|_| template.display_path.clone().into());
    
    // Create breadcrumb segments
    let path_segments = if decoded_path.is_empty() || decoded_path == "/" {
        Vec::new()
    } else {
        let parts: Vec<String> = decoded_path.trim_matches('/')
            .split('/')
            .map(|s| s.to_string())
            .collect();
        parts
    };
    
    // Build breadcrumb HTML
    let mut breadcrumb_html = String::new();
    let mut current_path = String::from("/");
    
    for (i, segment) in path_segments.iter().enumerate() {
        current_path.push_str(segment);
        if i < path_segments.len() - 1 {
            current_path.push('/');
            breadcrumb_html.push_str(&format!(r#"<div class="breadcrumb-item"><a href="/?p={}" class="breadcrumb-link">{}</a></div><span class="breadcrumb-separator">/</span>"#, 
                urlencoding::encode(&current_path), segment));
        } else {
            breadcrumb_html.push_str(&format!(r#"<div class="breadcrumb-item"><span class="breadcrumb-current">{}</span></div>"#, segment));
        }
    }
    
    let html = include_str!("../../templates/directory.html")
        .replace("{{path}}", &urlencoding::encode(&template.path))
        .replace("{{display_path}}", &decoded_path)
        .replace("{{breadcrumb_segments}}", &breadcrumb_html)
        .replace("{{directories_count}}", &template.directories.len().to_string())
        .replace("{{files_count}}", &template.files.len().to_string());

    // Render directories and files
    let mut directories_html = String::new();
    for dir in &template.directories {
        // Format date to be more compact
        let date_display = dir.modified.split_whitespace().last().unwrap_or(&dir.modified);
        
        directories_html.push_str(&format!(r#"
            <div class="card folder-card" data-share-path="{}" data-share-name="{}">
                <div class="share-menu">
                    <button type="button" class="share-menu-trigger" title="Share Options">
                        <svg viewBox="0 0 24 24">
                            <path fill="currentColor" d="M12,16A2,2 0 0,1 14,18A2,2 0 0,1 12,20A2,2 0 0,1 10,18A2,2 0 0,1 12,16M12,10A2,2 0 0,1 14,12A2,2 0 0,1 12,14A2,2 0 0,1 10,12A2,2 0 0,1 12,10M12,4A2,2 0 0,1 14,6A2,2 0 0,1 12,8A2,2 0 0,1 10,6A2,2 0 0,1 12,4Z" />
                        </svg>
                    </button>
                </div>
                <div class="card-header">
                    <div class="card-icon">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M20,18H4V8H20M20,6H12L10,4H4C2.89,4 2,4.89 2,6V18A2,2 0 0,0 4,20H20A2,2 0 0,0 22,18V8C22,6.89 21.1,6 20,6Z"/>
                        </svg>
                        <span class="file-ext">DIR</span>
                    </div>
                    <a href="/?p={}" class="card-title">{}</a>
                </div>
                <div class="card-meta">Folder  {}</div>
                <div class="card-actions">
                    <a href="/download_folder?p={}" class="btn btn-primary download-btn">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M5,20H19V18H5M19,9H15V3H9V9H5L12,16L19,9Z"/>
                        </svg>
                        Download
                    </a>
                </div>
            </div>
        "#,
        htmlescape::encode_minimal(&dir.path),
        htmlescape::encode_minimal(&dir.name),
        urlencoding::encode(&dir.path),
        dir.name,
        date_display,
        urlencoding::encode(&dir.path)));
    }

    let mut files_html = String::new();
    for file in &template.files {
        // Get file extension to show file type badge
        let extension = Path::new(&file.name)
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("");
        
        // Create a better display for the file size - keep it short
        let size_display = if file.size.contains("Dir") {
            "Folder".to_string()
        } else {
            file.size.replace(" bytes", "B").replace(" KB", "KB").replace(" MB", "MB")
        };
        
        // Format date to be more compact
        let date_display = file.modified.split_whitespace().last().unwrap_or(&file.modified);
            
        let (icon_svg, action_btn) = if extension.to_lowercase() == "chat" {
            (
                r#"<svg class="icon" viewBox="0 0 24 24" style="color: #06b6d4; filter: drop-shadow(0 0 4px rgba(6, 182, 212, 0.5));">
                    <path fill="currentColor" d="M20,2H4A2,2 0 0,0 2,4V22L6,18H20A2,2 0 0,0 22,16V4A2,2 0 0,0 20,2M12,14L9,11L10.4,9.6L12,11.2L14.6,8.6L16,10L12,14Z" />
                </svg>"#.to_string(),
                format!(
                    r#"<a href="/chat/viewer?file={}" class="btn btn-primary preview-btn" style="background: linear-gradient(135deg, #7c3aed, #06b6d4);">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12A10,10 0 0,0 12,2M12,4A2,2 0 0,1 14,6A2,2 0 0,1 12,8A2,2 0 0,1 10,6A2,2 0 0,1 12,4M12,18A6,6 0 0,1 6,12A6,6 0 0,1 12,6A6,6 0 0,1 18,12A6,6 0 0,1 12,18Z" />
                        </svg>
                        Open Chat
                    </a>"#,
                    urlencoding::encode(&file.path)
                )
            )
        } else {
            (
                r#"<svg class="icon" viewBox="0 0 24 24">
                    <path fill="currentColor" d="M13,9V3.5L18.5,9M6,2C4.89,2 4,2.89 4,4V20A2,2 0 0,0 6,22H18A2,2 0 0,0 20,20V8L14,2H6Z"/>
                </svg>"#.to_string(),
                format!(
                    r#"<a href="/preview?p={}" class="btn btn-primary preview-btn">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M12,9A3,3 0 0,0 9,12A3,3 0 0,0 12,15A3,3 0 0,0 15,12A3,3 0 0,0 12,9M12,17A5,5 0 0,1 7,12A5,5 0 0,1 12,7A5,5 0 0,1 17,12A5,5 0 0,1 12,17M12,4.5C7,4.5 2.73,7.61 1,12C2.73,16.39 7,19.5 12,19.5C17,19.5 21.27,16.39 23,12C21.27,7.61 17,4.5 12,4.5Z" />
                        </svg>
                        Preview
                    </a>"#,
                    urlencoding::encode(&file.path)
                )
            )
        };

        files_html.push_str(&format!(r#"
            <div class="card file-card" id="file-{}" data-share-path="{}" data-share-name="{}">
                <div class="share-menu">
                    <button type="button" class="share-menu-trigger" title="Share Options">
                        <svg viewBox="0 0 24 24">
                            <path fill="currentColor" d="M12,16A2,2 0 0,1 14,18A2,2 0 0,1 12,20A2,2 0 0,1 10,18A2,2 0 0,1 12,16M12,10A2,2 0 0,1 14,12A2,2 0 0,1 12,14A2,2 0 0,1 10,12A2,2 0 0,1 12,10M12,4A2,2 0 0,1 14,6A2,2 0 0,1 12,8A2,2 0 0,1 10,6A2,2 0 0,1 12,4Z" />
                        </svg>
                    </button>
                </div>
                <div class="card-header">
                    <div class="card-icon">
                        {}
                        <span class="file-ext">{}</span>
                    </div>
                    <span class="card-title">{}</span>
                </div>
                <div class="card-meta">{}  {}</div>
                <div class="card-actions">
                    <a href="/download?p={}" class="btn btn-primary download-btn" data-filename="{}" data-size="{}">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M5,20H19V18H5M19,9H15V3H9V9H5L12,16L19,9Z"/>
                        </svg>
                        Download
                    </a>
                    {}
                    <div class="download-progress"></div>
                </div>
            </div>
        "#, 
        file.name,
        htmlescape::encode_minimal(&file.path),
        htmlescape::encode_minimal(&file.name),
        icon_svg,
        extension.to_uppercase(),
        file.name, 
        size_display, 
        date_display, 
        urlencoding::encode(&file.path), 
        file.name,
        file.size.replace(" bytes", "").replace(" KB", "000").replace(" MB", "000000").trim(),
        action_btn
        ));
    }

    let html = html
        .replace("{{directories}}", &directories_html)
        .replace("{{files}}", &files_html);

    html
}

#[get("/download")]
pub async fn download_file(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req).await {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return Ok(HttpResponse::Forbidden().body("File system access is disabled"));
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(file_path) = params.get("p") {
        let path = Path::new(file_path);
        if !path.exists() || !path.is_file() {
            return Ok(fs.error_page(404, "File not found"));
        }

        // Get file metadata
        let metadata = match tokio::fs::metadata(path).await {
            Ok(m) => m,
            Err(_) => return Ok(fs.error_page(500, "Failed to read file metadata"))
        };

        let file_size = metadata.len();
        let file_name = path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file");

        // Get content type
        let content_type = get_content_type(file_path);

        // Open file
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(_) => return Ok(fs.error_page(500, "Failed to open file"))
        };

        // Create a streamed response using ReaderStream
        let stream = ReaderStream::new(file);
        Ok(HttpResponse::Ok()
            .insert_header(("Content-Type", content_type))
            .insert_header(("Content-Disposition", format!("attachment; filename=\"{}\"", file_name)))
            .insert_header(("Content-Length", file_size.to_string()))
            .streaming(stream))
    } else {
        Ok(fs.error_page(400, "No file specified"))
    }
}

#[get("/raw")]
pub async fn raw_file(
    req: HttpRequest,
    file_server: web::Data<Arc<Mutex<FileServer>>>
) -> Result<HttpResponse, Error> {
    // Check authentication
    if !is_authenticated(&req).await {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
    }

    // Check if file system is enabled
    if !FILESYSTEM_ENABLED.load(Ordering::Relaxed) {
        return Ok(HttpResponse::Forbidden().body("File system access is disabled"));
    }

    let fs = file_server.lock().await;
    let query_string = req.query_string();
    let mut params = HashMap::new();
    
    // Parse query params manually
    if !query_string.is_empty() {
        for pair in query_string.split('&') {
            if let Some(idx) = pair.find('=') {
                let key = &pair[..idx];
                let val = &pair[idx + 1..];
                params.insert(key.to_string(), decode(val).unwrap_or_default().to_string());
            }
        }
    }
    
    if let Some(file_path) = params.get("p") {
        let path = Path::new(file_path);
        if !path.exists() || !path.is_file() {
            return Ok(fs.error_page(404, "File not found"));
        }

        // Get file metadata
        let metadata = match tokio::fs::metadata(path).await {
            Ok(m) => m,
            Err(_) => return Ok(fs.error_page(500, "Failed to read file metadata"))
        };

        let file_size = metadata.len();

        // Get content type
        let content_type = get_content_type(file_path);

        // Open file
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(_) => return Ok(fs.error_page(500, "Failed to open file"))
        };

        Ok(HttpResponse::Ok()
            .content_type(content_type)
            .append_header(("Content-Disposition", "inline"))
            .insert_header(("Content-Length", file_size.to_string()))
            .streaming(ReaderStream::new(file)))
    } else {
        Ok(fs.error_page(400, "No file specified"))
    }
}

// Add render functions for previews
fn render_preview_info_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary: #3b82f6;
            --primary-dark: #2563eb;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
            --card-bg: rgba(15, 23, 42, 0.6);
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        .preview-container {{
            background: var(--card-bg);
            padding: 2rem;
            border-radius: 1rem;
            max-width: 600px;
            width: 100%;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
        }}
        .preview-icon {{
            font-size: 4rem;
            margin-bottom: 1.5rem;
            color: var(--primary);
            text-align: center;
        }}
        .preview-title {{
            font-size: 1.5rem;
            font-weight: 600;
            margin-bottom: 0.5rem;
            text-align: center;
        }}
        .preview-info {{
            font-size: 1rem;
            color: var(--text-secondary);
            margin-bottom: 2rem;
            text-align: center;
        }}
        .preview-actions {{
            display: flex;
            gap: 1rem;
            justify-content: center;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.75rem 1.5rem;
            border-radius: 0.5rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.3s;
        }}
        .preview-btn:hover {{
            background: var(--primary-dark);
            transform: translateY(-2px);
        }}
        .preview-btn svg {{
            width: 1.25rem;
            height: 1.25rem;
            margin-right: 0.5rem;
        }}
    </style>
</head>
<body>
    <div class="preview-container">
        <div class="preview-icon"></div>
        <div class="preview-title">{}</div>
        <div class="preview-info">{} bytes - {}</div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">
                <svg viewBox="0 0 24 24"><path fill="currentColor" d="M20,11V13H8L13.5,18.5L12.08,19.92L4.16,12L12.08,4.08L13.5,5.5L8,11H20Z"/></svg>
                Back to folder
            </a>
            <a href="/download?p={}" class="preview-btn">
                <svg viewBox="0 0 24 24"><path fill="currentColor" d="M5,20H19V18H5M19,9H15V3H9V9H5L12,16L19,9Z"/></svg>
                Download
            </a>
        </div>
    </div>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path)
    )
}

fn render_video_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Video Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <link href="https://vjs.zencdn.net/7.20.3/video-js.css" rel="stylesheet" />
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .video-container {{
            position: relative;
            width: 100%;
            max-width: 1280px;
            margin: 0 auto;
            border-radius: 0.5rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        .video-js {{
            width: 100%;
            height: calc(100vh - 150px);
            min-height: 360px;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div class="video-container">
        <video id="preview-video" class="video-js vjs-big-play-centered" controls preload="auto">
            <source src="{}" type="{}">
            <p class="vjs-no-js">
                To view this video please enable JavaScript, and consider upgrading to a web browser that
                <a href="https://videojs.com/html5-video-support/" target="_blank">supports HTML5 video</a>
            </p>
        </video>
    </div>
    <script src="https://vjs.zencdn.net/7.20.3/video.min.js"></script>
    <script>
        videojs('preview-video', {{
            fluid: true,
            playbackRates: [0.5, 1, 1.5, 2],
            controlBar: {{
                children: [
                    'playToggle',
                    'volumePanel',
                    'currentTimeDisplay',
                    'timeDivider',
                    'durationDisplay',
                    'progressControl',
                    'playbackRateMenuButton',
                    'fullscreenToggle'
                ]
            }}
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path),
        file_path,
        metadata.content_type
    )
}

fn render_audio_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audio Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/plyr/3.7.2/plyr.css" rel="stylesheet" />
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
            --card-bg: rgba(15, 23, 42, 0.6);
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 2rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .audio-container {{
            background: var(--card-bg);
            padding: 2rem;
            border-radius: 1rem;
            max-width: 800px;
            width: 100%;
            margin: 0 auto;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
        }}
        .plyr {{
            border-radius: 0.5rem;
            overflow: hidden;
        }}
        .plyr--audio .plyr__controls {{
            background: rgba(255, 255, 255, 0.1);
            color: var(--text);
            padding: 1.5rem;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div class="audio-container">
        <audio id="player" controls>
            <source src="{}" type="{}">
            Your browser does not support the audio element.
        </audio>
    </div>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/plyr/3.7.2/plyr.min.js"></script>
    <script>
        const player = new Plyr('#player', {{
            controls: [
                'play',
                'progress',
                'current-time',
                'duration',
                'mute',
                'volume',
                'download'
            ]
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path),
        file_path,
        metadata.content_type
    )
}

fn render_code_preview_page(metadata: &PreviewMetadata, content: &[u8]) -> String {
    // Get language class for syntax highlighting
    let lang_class = match metadata.extension.as_str() {
        "js" | "jsx" => "javascript",
        "ts" | "tsx" => "typescript",
        "py" => "python",
        "rs" => "rust",
        "c" | "cpp" | "h" => "cpp",
        "java" => "java",
        "go" => "go",
        "rb" => "ruby",
        "php" => "php",
        "sh" | "bash" | "zsh" | "fish" => "bash",
        "html" | "htm" => "html",
        "css" | "scss" | "less" | "sass" => "css",
        "json" => "json",
        "xml" => "xml",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "md" | "markdown" => "markdown",
        "sql" => "sql",
        "swift" => "swift",
        "kt" | "kts" => "kotlin",
        "dart" => "dart",
        "lua" => "lua",
        "r" => "r",
        "pl" => "perl",
        "cs" => "csharp",
        "fs" | "fsx" => "fsharp",
        _ => "plaintext",
    };

    // For text files, show preview with better size limit
    let preview_size = std::cmp::min(content.len(), 500 * 1024); // Limit to 500KB for large text files
    let preview_text = if let Ok(text) = String::from_utf8(content[..preview_size].to_vec()) {
        if text.len() < content.len() {
            format!("{}\n\n[File truncated - too large to display completely]", text)
        } else {
            text
        }
    } else {
        "Binary content (preview not available)".to_string()
    };

    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Code Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Fira+Code:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/styles/github-dark.min.css" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/highlight.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/languages/{}.min.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
            --code-bg: #282c34;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            line-height: 1.5;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
            position: sticky;
            top: 0;
            background: var(--bg);
            padding: 1rem 0;
            z-index: 10;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .code-container {{
            background: var(--code-bg);
            border-radius: 0.5rem;
            overflow: hidden;
            margin: 0;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        pre {{
            margin: 0;
            padding: 1.5rem;
            overflow-x: auto;
        }}
        code {{
            font-family: 'Fira Code', monospace !important;
            font-size: 0.9rem !important;
            line-height: 1.5 !important;
        }}
        .hljs {{
            background: transparent !important;
            padding: 0 !important;
        }}
        .line-numbers {{
            position: absolute;
            left: 0;
            top: 0;
            padding: 1.5rem 0.5rem;
            color: var(--text-secondary);
            background: rgba(0, 0, 0, 0.2);
            text-align: right;
            user-select: none;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
            <button id="copyBtn" class="preview-btn">Copy Code</button>
        </div>
    </div>
    <div class="code-container">
        <pre><code class="language-{}">{}</code></pre>
    </div>
    <script>
        hljs.highlightAll();
        
        // Add copy functionality
        document.getElementById('copyBtn').addEventListener('click', function() {{
            const code = document.querySelector('code').innerText;
            navigator.clipboard.writeText(code).then(() => {{
                this.textContent = 'Copied!';
                setTimeout(() => this.textContent = 'Copy Code', 2000);
            }});
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        lang_class,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(&metadata.name).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(&metadata.name),
        lang_class,
        htmlescape::encode_minimal(&preview_text)
    )
}

fn render_pdf_preview_page(metadata: &PreviewMetadata, file_path: &str, content: &[u8]) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PDF Preview: {0}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
            position: sticky;
            top: 0;
            background: var(--bg);
            padding: 1rem 0;
            z-index: 10;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
            border: none;
            cursor: pointer;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .preview-layout {{
            display: flex;
            gap: 1.5rem;
            flex: 1;
            padding: 1rem;
            height: calc(100vh - 120px);
            overflow: hidden;
        }}
        .thumbnail-sidebar {{
            width: 180px;
            flex-shrink: 0;
            background: rgba(0, 0, 0, 0.2);
            border-radius: 0.5rem;
            padding: 0.75rem;
            overflow-y: auto;
            height: 100%;
            position: sticky;
            top: 0;
        }}
        .thumbnail-list {{
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }}
        .thumbnail-item {{
            position: relative;
            cursor: pointer;
            border-radius: 0.375rem;
            overflow: hidden;
            transition: all 0.2s;
            background: rgba(255, 255, 255, 0.05);
            padding: 0.25rem;
        }}
        .thumbnail-item:hover {{
            transform: translateY(-2px);
            background: rgba(255, 255, 255, 0.1);
        }}
        .thumbnail-item.active {{
            outline: 2px solid var(--primary);
            background: rgba(59, 130, 246, 0.1);
        }}
        .thumbnail-canvas {{
            width: 100%;
            height: auto;
            display: block;
            background: white;
            border-radius: 0.25rem;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
        }}
        .thumbnail-number {{
            position: absolute;
            bottom: 0.25rem;
            right: 0.25rem;
            background: rgba(0, 0, 0, 0.75);
            color: white;
            padding: 0.125rem 0.375rem;
            border-radius: 0.25rem;
            font-size: 0.75rem;
            backdrop-filter: blur(4px);
        }}
        .preview-container {{
            flex: 1;
            background: white;
            border-radius: 0.5rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
            position: relative;
            display: flex;
            align-items: center;
            justify-content: center;
            height: 100%;
        }}
        #pdf-viewer {{
            max-width: 100%;
            max-height: 100%;
            display: block;
        }}
        #loading {{
            position: absolute;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            background: rgba(0, 0, 0, 0.8);
            color: white;
            padding: 1rem 2rem;
            border-radius: 0.5rem;
            backdrop-filter: blur(8px);
            z-index: 100;
        }}
        #pdf-controls {{
            position: fixed;
            bottom: 2rem;
            left: 50%;
            transform: translateX(-50%);
            background: rgba(0, 0, 0, 0.85);
            padding: 0.75rem 1rem;
            border-radius: 0.75rem;
            display: flex;
            gap: 0.75rem;
            align-items: center;
            backdrop-filter: blur(8px);
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
            z-index: 100;
        }}
        #page-num {{
            color: white;
            margin: 0 0.75rem;
            font-size: 0.875rem;
        }}
        #zoom-controls {{
            display: flex;
            gap: 0.375rem;
            margin-left: 1rem;
            border-left: 1px solid rgba(255, 255, 255, 0.2);
            padding-left: 1rem;
        }}
        .control-btn {{
            background: rgba(255, 255, 255, 0.1);
            border: 1px solid rgba(255, 255, 255, 0.2);
            color: white;
            padding: 0.375rem 0.75rem;
            border-radius: 0.375rem;
            cursor: pointer;
            font-size: 0.875rem;
            transition: all 0.2s;
        }}
        .control-btn:hover {{
            background: rgba(255, 255, 255, 0.2);
        }}
        .preview-header {{
            position: sticky;
            top: 0;
            background: var(--bg);
            padding: 1rem;
            margin: -1rem -1rem 0;
            z-index: 10;
            border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        }}
        .error-message {{
            text-align: center;
            padding: 2rem;
            color: #ef4444;
            background: rgba(239, 68, 68, 0.1);
            border-radius: 0.5rem;
            margin: 1rem 0;
        }}
        .preview-controls {{
            display: flex;
            align-items: center;
            gap: 1rem;
        }}
        .view-toggle {{
            display: flex;
            background: rgba(0, 0, 0, 0.25);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 0.5rem;
            padding: 0.25rem;
        }}
        .toggle-btn {{
            background: transparent;
            border: none;
            color: var(--text-secondary);
            padding: 0.35rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.85rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .toggle-btn.active {{
            background: var(--primary);
            color: white;
        }}
        .view-pane {{
            display: none;
            height: 100%;
        }}
        .view-pane.active {{
            display: flex;
            flex-direction: column;
        }}
        .code-container {{
            background: #1e1e1e;
            height: calc(100vh - 120px);
            overflow: auto;
            margin: 1rem;
            border-radius: 0.5rem;
            border: 1px solid rgba(255, 255, 255, 0.1);
        }}
        pre {{
            margin: 0;
            padding: 1.5rem;
        }}
        code {{
            font-family: 'Fira Code', monospace !important;
            font-size: 0.9rem !important;
            color: #e2e8f0;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{0}</div>
            <div class="preview-info">{1} bytes - {2}</div>
        </div>
        <div class="preview-controls">
            <div class="view-toggle">
                <button class="toggle-btn active" id="btn-rendered" onclick="switchView('rendered')">Rendered PDF</button>
                <button class="toggle-btn" id="btn-raw" onclick="switchView('raw')">View Raw Hex</button>
            </div>
            <div class="preview-actions">
                <a href="/?p={3}" class="preview-btn">Back to folder</a>
                <a href="/download?p={4}" class="preview-btn">Download</a>
            </div>
        </div>
    </div>
    
    <div id="pane-rendered" class="view-pane active">
        <div class="preview-layout">
            <div class="thumbnail-sidebar">
                <div class="thumbnail-list" id="thumbnail-list"></div>
            </div>
            <div class="preview-container">
                <div id="loading">Loading PDF...</div>
                <canvas id="pdf-viewer"></canvas>
            </div>
        </div>
        <div id="pdf-controls">
            <button class="control-btn" id="prev">Previous</button>
            <span id="page-num">Page: 1 / 1</span>
            <button class="control-btn" id="next">Next</button>
            <div id="zoom-controls">
                <button class="control-btn" id="zoom-out">-</button>
                <button class="control-btn" id="zoom-reset">100%</button>
                <button class="control-btn" id="zoom-in">+</button>
            </div>
        </div>
    </div>

    <div id="pane-raw" class="view-pane">
        <div class="code-container">
            <pre><code class="language-plaintext">{5}</code></pre>
        </div>
    </div>
    <script>
        function switchView(view) {{
            document.querySelectorAll('.toggle-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.view-pane').forEach(p => p.classList.remove('active'));
            
            if (view === 'rendered') {{
                document.getElementById('btn-rendered').classList.add('active');
                document.getElementById('pane-rendered').classList.add('active');
            }} else {{
                document.getElementById('btn-raw').classList.add('active');
                document.getElementById('pane-raw').classList.add('active');
            }}
        }}

        // Initialize PDF.js
        pdfjsLib.GlobalWorkerOptions.workerSrc = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';
        
        let pdfDoc = null;
        let pageNum = 1;
        let scale = 1.0;
        const canvas = document.getElementById('pdf-viewer');
        const ctx = canvas.getContext('2d');
        const loading = document.getElementById('loading');
        const thumbnailList = document.getElementById('thumbnail-list');
        
        // Load the PDF
        const loadingTask = pdfjsLib.getDocument({{
            url: '/download?p={4}',
            withCredentials: true
        }});

        loadingTask.promise.then(async function(pdf) {{
            pdfDoc = pdf;
            document.getElementById('page-num').textContent = `Page: ${{pageNum}} / ${{pdf.numPages}}`;
            loading.style.display = 'none';
            
            // Generate thumbnails
            for (let i = 1; i <= pdf.numPages; i++) {{
                const thumbnailItem = document.createElement('div');
                thumbnailItem.className = `thumbnail-item${{i === 1 ? ' active' : ''}}`;
                thumbnailItem.innerHTML = `
                    <canvas class="thumbnail-canvas" id="thumbnail-${{i}}"></canvas>
                    <div class="thumbnail-number">Page ${{i}}</div>
                `;
                thumbnailList.appendChild(thumbnailItem);
                
                // Load thumbnail
                const page = await pdf.getPage(i);
                const viewport = page.getViewport({{ scale: 0.2 }});
                const thumbnailCanvas = document.getElementById(`thumbnail-${{i}}`);
                thumbnailCanvas.height = viewport.height;
                thumbnailCanvas.width = viewport.width;
                
                await page.render({{
                    canvasContext: thumbnailCanvas.getContext('2d'),
                    viewport: viewport
                }}).promise;
                
                // Add click handler
                thumbnailItem.addEventListener('click', () => {{
                    pageNum = i;
                    renderPage(i);
                    updateActiveThumbnail();
                }});
            }}
            
            renderPage(pageNum);
        }}).catch(function(error) {{
            console.error('Error loading PDF:', error);
            loading.innerHTML = `
                <div class="error-message">
                    <p>Error loading PDF.</p>
                    <p>Please try downloading the file instead.</p>
                    <p><small>Error: ${{error.message}}</small></p>
                </div>
            `;
        }});
        
        function updateActiveThumbnail() {{
            document.querySelectorAll('.thumbnail-item').forEach((item, index) => {{
                item.classList.toggle('active', index + 1 === pageNum);
            }});
            
            // Scroll thumbnail into view
            const activeThumbnail = document.querySelector('.thumbnail-item.active');
            if (activeThumbnail) {{
                activeThumbnail.scrollIntoView({{ behavior: 'smooth', block: 'nearest' }});
            }}
        }}
        
        function renderPage(num) {{
            loading.style.display = 'block';
            pdfDoc.getPage(num).then(function(page) {{
                // Get device pixel ratio and container size
                const pixelRatio = window.devicePixelRatio || 1;
                const containerWidth = canvas.parentElement.clientWidth;
                
                // Calculate scale to fit the page width within the container
                const viewport = page.getViewport({{ scale: 1.0 }});
                const scaleRequired = (containerWidth / viewport.width);
                scale = Math.min(scaleRequired, 1.5); // Allow slightly larger than 100% for better clarity
                
                // Create viewport with device pixel ratio considered
                const scaledViewport = page.getViewport({{ scale: scale * pixelRatio }});
                
                // Set canvas size with pixel ratio for sharp rendering
                canvas.style.width = Math.floor(scaledViewport.width / pixelRatio) + 'px';
                canvas.style.height = Math.floor(scaledViewport.height / pixelRatio) + 'px';
                canvas.width = Math.floor(scaledViewport.width);
                canvas.height = Math.floor(scaledViewport.height);
                
                // Configure canvas context for better rendering
                const ctx = canvas.getContext('2d', {{ alpha: false }});
                ctx.imageSmoothingEnabled = true;
                ctx.imageSmoothingQuality = 'high';
                
                const renderContext = {{
                    canvasContext: ctx,
                    viewport: scaledViewport,
                    enableWebGL: true,
                    renderInteractiveForms: true
                }};
                
                return page.render(renderContext).promise.then(() => {{
                    loading.style.display = 'none';
                    document.getElementById('page-num').textContent = `Page: ${{num}} / ${{pdfDoc.numPages}}`;
                    updateActiveThumbnail();
                }});
            }}).catch(error => {{
                console.error('Error rendering page:', error);
                loading.innerHTML = `
                    <div class="error-message">
                        <p>Error rendering page ${{num}}.</p>
                        <p>Please try downloading the file instead.</p>
                    </div>
                `;
            }});
        }}
        
        // Also update thumbnail rendering for better quality
        async function renderThumbnail(page, index) {{
            const pixelRatio = window.devicePixelRatio || 1;
            const viewport = page.getViewport({{ scale: 0.2 * pixelRatio }});
            const thumbnailCanvas = document.getElementById(`thumbnail-${{index}}`);
            
            // Set thumbnail canvas size with pixel ratio
            thumbnailCanvas.style.width = Math.floor(viewport.width / pixelRatio) + 'px';
            thumbnailCanvas.style.height = Math.floor(viewport.height / pixelRatio) + 'px';
            thumbnailCanvas.width = Math.floor(viewport.width);
            thumbnailCanvas.height = Math.floor(viewport.height);
            
            const ctx = thumbnailCanvas.getContext('2d', {{ alpha: false }});
            ctx.imageSmoothingEnabled = true;
            ctx.imageSmoothingQuality = 'high';
            
            await page.render({{
                canvasContext: ctx,
                viewport: viewport,
                enableWebGL: true
            }}).promise;
        }}
        
        // Update the thumbnail generation in the PDF loading section
        loadingTask.promise.then(async function(pdf) {{
            pdfDoc = pdf;
            document.getElementById('page-num').textContent = `Page: ${{pageNum}} / ${{pdf.numPages}}`;
            loading.style.display = 'none';
            
            // Generate thumbnails with improved quality
            for (let i = 1; i <= pdf.numPages; i++) {{
                const thumbnailItem = document.createElement('div');
                thumbnailItem.className = `thumbnail-item${{i === 1 ? ' active' : ''}}`;
                thumbnailItem.innerHTML = `
                    <canvas class="thumbnail-canvas" id="thumbnail-${{i}}"></canvas>
                    <div class="thumbnail-number">Page ${{i}}</div>
                `;
                thumbnailList.appendChild(thumbnailItem);
                
                // Load thumbnail with better quality
                const page = await pdf.getPage(i);
                await renderThumbnail(page, i);
                
                thumbnailItem.addEventListener('click', () => {{
                    pageNum = i;
                    renderPage(i);
                    updateActiveThumbnail();
                }});
            }}
            
            renderPage(pageNum);
        }}).catch(function(error) {{
            console.error('Error loading PDF:', error);
            loading.innerHTML = `
                <div class="error-message">
                    <p>Error loading PDF.</p>
                    <p>Please try downloading the file instead.</p>
                    <p><small>Error: ${{error.message}}</small></p>
                </div>
            `;
        }});
        
        // Previous page
        document.getElementById('prev').addEventListener('click', function() {{
            if (pageNum <= 1) return;
            pageNum--;
            renderPage(pageNum);
        }});
        
        // Next page
        document.getElementById('next').addEventListener('click', function() {{
            if (pageNum >= pdfDoc.numPages) return;
            pageNum++;
            renderPage(pageNum);
        }});
        
        // Zoom controls with adjusted scale calculation
        document.getElementById('zoom-in').addEventListener('click', function() {{
            const containerWidth = canvas.parentElement.clientWidth;
            const currentWidth = canvas.width;
            const newScale = scale * 1.2;
            if (currentWidth * 1.2 <= containerWidth * 2) {{ // Limit max zoom to 200% of container width
                scale = newScale;
                renderPage(pageNum);
            }}
        }});
        
        document.getElementById('zoom-out').addEventListener('click', function() {{
            const containerWidth = canvas.parentElement.clientWidth;
            const viewport = pdfDoc.getPage(pageNum).then(page => {{
                const baseViewport = page.getViewport({{ scale: 1.0 }});
                const minScale = containerWidth / baseViewport.width * 0.5; // Don't scale smaller than 50% of fit-width
                const newScale = scale * 0.8;
                if (newScale >= minScale) {{
                    scale = newScale;
                    renderPage(pageNum);
                }}
            }});
        }});
        
        document.getElementById('zoom-reset').addEventListener('click', function() {{
            pdfDoc.getPage(pageNum).then(page => {{
                const containerWidth = canvas.parentElement.clientWidth;
                const viewport = page.getViewport({{ scale: 1.0 }});
                scale = containerWidth / viewport.width;
                renderPage(pageNum);
            }});
        }});
        
        // Keyboard navigation
        document.addEventListener('keydown', function(e) {{
            if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {{
                document.getElementById('prev').click();
            }} else if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {{
                document.getElementById('next').click();
            }}
        }});
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path),
        render_hex_dump(content)
    )
}

fn render_office_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    // Try to extract text based on extension
    let ext = metadata.extension.as_str();
    let extracted_text = match ext {
        "docx" => extract_docx_text(file_path),
        "xlsx" => extract_xlsx_text(file_path),
        "pptx" => extract_pptx_text(file_path),
        _ => Err(anyhow::anyhow!("Unsupported extension")),
    };

    let has_extracted = extracted_text.is_ok();
    let display_text = match extracted_text {
        Ok(t) => t,
        Err(e) => format!("Could not extract text from document: {}. Plaintext preview is unavailable.", e),
    };

    // Read raw file content for Hex dump
    let hex_dump = if let Ok(mut file) = std::fs::File::open(file_path) {
        let mut buffer = Vec::new();
        let _ = file.read_to_end(&mut buffer);
        render_hex_dump(&buffer)
    } else {
        "Failed to read file content for hex dump".to_string()
    };

    let parent_path = Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy();
    let encoded_path = urlencoding::encode(file_path);

    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Document Preview: {0}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Fira+Code:wght@400;500&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #0f172a;
            --card-bg: #1e293b;
            --border: #334155;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            margin: 0;
            padding: 0;
            height: 100vh;
            display: flex;
            flex-direction: column;
            overflow: hidden;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: var(--card-bg);
            border-bottom: 1px solid var(--border);
            padding: 0.75rem 1.5rem;
            z-index: 10;
        }}
        .preview-title-container {{
            display: flex;
            flex-direction: column;
        }}
        .preview-title {{
            font-size: 1.1rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.75rem;
            margin-top: 0.15rem;
        }}
        .preview-controls {{
            display: flex;
            align-items: center;
            gap: 1rem;
        }}
        .view-toggle {{
            display: flex;
            background: rgba(0, 0, 0, 0.25);
            border: 1px solid var(--border);
            border-radius: 0.5rem;
            padding: 0.25rem;
        }}
        .toggle-btn {{
            background: transparent;
            border: none;
            color: var(--text-secondary);
            padding: 0.35rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.85rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .toggle-btn.active {{
            background: var(--primary);
            color: white;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border);
            color: var(--text);
            text-decoration: none;
            padding: 0.4rem 0.85rem;
            border-radius: 0.375rem;
            font-size: 0.85rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            background: rgba(255, 255, 255, 0.1);
        }}
        .preview-btn-primary {{
            background: var(--primary);
            border-color: var(--primary);
        }}
        .preview-btn-primary:hover {{
            background: #2563eb;
        }}
        .content-area {{
            flex: 1;
            position: relative;
            width: 100%;
            height: calc(100vh - 60px);
        }}
        .view-pane {{
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            display: none;
            overflow: auto;
        }}
        .view-pane.active {{
            display: block;
        }}
        .reader-container {{
            max-width: 800px;
            margin: 2rem auto;
            padding: 2.5rem;
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 0.75rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
            line-height: 1.6;
            color: #e2e8f0;
            white-space: pre-wrap;
        }}
        .reader-unsupported {{
            text-align: center;
            padding: 3rem;
            color: var(--text-secondary);
        }}
        .code-container {{
            background: #1e1e1e;
            height: 100%;
            overflow: auto;
            margin: 0;
        }}
        pre {{
            margin: 0;
            padding: 1.5rem;
        }}
        code {{
            font-family: 'Fira Code', monospace !important;
            font-size: 0.9rem !important;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div class="preview-title-container">
            <div class="preview-title">{0}</div>
            <div class="preview-info">{1} bytes - {2}</div>
        </div>
        <div class="preview-controls">
            <div class="view-toggle">
                <button class="toggle-btn active" id="btn-rendered" onclick="switchView('rendered')">Document Text</button>
                <button class="toggle-btn" id="btn-raw" onclick="switchView('raw')">View Raw Hex</button>
            </div>
            <div class="preview-actions">
                <a href="/?p={3}" class="preview-btn">Back to folder</a>
                <a href="/download?p={4}" class="preview-btn preview-btn-primary">Download</a>
            </div>
        </div>
    </div>
    
    <div class="content-area">
        <div class="view-pane active" id="pane-rendered">
            <div class="{5}">
{6}
            </div>
        </div>
        <div class="view-pane" id="pane-raw">
            <div class="code-container">
                <pre><code class="language-plaintext">{7}</code></pre>
            </div>
        </div>
    </div>

    <script>
        function switchView(view) {{
            document.querySelectorAll('.toggle-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.view-pane').forEach(p => p.classList.remove('active'));
            
            if (view === 'rendered') {{
                document.getElementById('btn-rendered').classList.add('active');
                document.getElementById('pane-rendered').classList.add('active');
            }} else {{
                document.getElementById('btn-raw').classList.add('active');
                document.getElementById('pane-raw').classList.add('active');
            }}
        }}
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.size,
        metadata.content_type,
        parent_path,
        encoded_path,
        if has_extracted { "reader-container" } else { "reader-container reader-unsupported" },
        display_text,
        hex_dump
    )
}

fn render_3d_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>3D Preview: {}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/controls/OrbitControls.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/GLTFLoader.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/OBJLoader.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/STLLoader.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/loaders/FBXLoader.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #1e293b;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            padding: 2rem;
            margin: 0;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1rem;
        }}
        .preview-title {{
            font-size: 1.25rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.875rem;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: var(--primary);
            color: white;
            text-decoration: none;
            padding: 0.5rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        #model-container {{
            flex: 1;
            background: #000;
            border-radius: 0.5rem;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }}
        #loading {{
            position: absolute;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            color: var(--text);
            font-size: 1.25rem;
            text-align: center;
        }}
        .controls-info {{
            position: absolute;
            bottom: 1rem;
            left: 1rem;
            background: rgba(0, 0, 0, 0.5);
            padding: 0.5rem 1rem;
            border-radius: 0.5rem;
            font-size: 0.875rem;
            color: var(--text);
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{}</div>
            <div class="preview-info">{} bytes - {}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={}" class="preview-btn">Back to folder</a>
            <a href="/download?p={}" class="preview-btn">Download</a>
        </div>
    </div>
    <div id="model-container">
        <div id="loading">Loading 3D model...</div>
        <div class="controls-info">
            Left click + drag: Rotate | Right click + drag: Pan | Scroll: Zoom
        </div>
    </div>
    <script>
        let scene, camera, renderer, controls, model;
        
        function init() {{
            // Create scene
            scene = new THREE.Scene();
            scene.background = new THREE.Color(0x000000);
            
            // Create camera
            camera = new THREE.PerspectiveCamera(75, window.innerWidth / window.innerHeight, 0.1, 1000);
            camera.position.z = 5;
            
            // Create renderer
            renderer = new THREE.WebGLRenderer({{ antialias: true }});
            renderer.setSize(window.innerWidth, window.innerHeight);
            document.getElementById('model-container').appendChild(renderer.domElement);
            
            // Add lights
            const ambientLight = new THREE.AmbientLight(0xffffff, 0.5);
            scene.add(ambientLight);
            
            const directionalLight = new THREE.DirectionalLight(0xffffff, 0.8);
            directionalLight.position.set(0, 1, 1);
            scene.add(directionalLight);
            
            // Add controls
            controls = new THREE.OrbitControls(camera, renderer.domElement);
            controls.enableDamping = true;
            controls.dampingFactor = 0.05;
            
            // Load model based on file extension
            const extension = '{}';
            const modelPath = '{}';
            
            switch(extension.toLowerCase()) {{
                case 'obj':
                    const objLoader = new THREE.OBJLoader();
                    objLoader.load(modelPath, onModelLoad, onProgress, onError);
                    break;
                    
                case 'stl':
                    const stlLoader = new THREE.STLLoader();
                    stlLoader.load(modelPath, function(geometry) {{
                        const material = new THREE.MeshPhongMaterial({{ color: 0xaaaaaa }});
                        const mesh = new THREE.Mesh(geometry, material);
                        onModelLoad(mesh);
                    }}, onProgress, onError);
                    break;
                    
                case 'gltf':
                case 'glb':
                    const gltfLoader = new THREE.GLTFLoader();
                    gltfLoader.load(modelPath, function(gltf) {{
                        onModelLoad(gltf.scene);
                    }}, onProgress, onError);
                    break;
                    
                case 'fbx':
                    const fbxLoader = new THREE.FBXLoader();
                    fbxLoader.load(modelPath, onModelLoad, onProgress, onError);
                    break;
            }}
            
            // Handle window resize
            window.addEventListener('resize', onWindowResize, false);
        }}
        
        function onModelLoad(loadedModel) {{
            model = loadedModel;
            scene.add(model);
            
            // Center and scale model
            const box = new THREE.Box3().setFromObject(model);
            const center = box.getCenter(new THREE.Vector3());
            const size = box.getSize(new THREE.Vector3());
            
            const maxDim = Math.max(size.x, size.y, size.z);
            const scale = 3 / maxDim;
            model.scale.multiplyScalar(scale);
            
            model.position.sub(center.multiplyScalar(scale));
            
            // Hide loading message
            document.getElementById('loading').style.display = 'none';
        }}
        
        function onProgress(xhr) {{
            const percentComplete = xhr.loaded / xhr.total * 100;
            document.getElementById('loading').textContent = `Loading... ${{Math.round(percentComplete)}}%`;
        }}
        
        function onError(error) {{
            console.error('Error loading 3D model:', error);
            document.getElementById('loading').textContent = 'Error loading 3D model';
        }}
        
        function onWindowResize() {{
            camera.aspect = window.innerWidth / window.innerHeight;
            camera.updateProjectionMatrix();
            renderer.setSize(window.innerWidth, window.innerHeight);
        }}
        
        function animate() {{
            requestAnimationFrame(animate);
            controls.update();
            renderer.render(scene, camera);
        }}
        
        init();
        animate();
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(&metadata.name).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(&metadata.name),
        metadata.extension,
        file_path
    )
}

fn extract_docx_text(file_path: &str) -> Result<String, anyhow::Error> {
    let file = std::fs::File::open(file_path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut xml_file = archive.by_name("word/document.xml")?;
    let mut content = String::new();
    xml_file.read_to_string(&mut content)?;
    
    // Strip XML tags to get raw text
    let mut text = String::new();
    let mut inside_tag = false;
    for c in content.chars() {
        if c == '<' {
            inside_tag = true;
        } else if c == '>' {
            inside_tag = false;
        } else if !inside_tag {
            text.push(c);
        }
    }
    
    let text = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
        
    Ok(text)
}

fn extract_xlsx_text(file_path: &str) -> Result<String, anyhow::Error> {
    let file = std::fs::File::open(file_path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut xml_file = archive.by_name("xl/sharedStrings.xml")?;
    let mut content = String::new();
    xml_file.read_to_string(&mut content)?;
    
    let mut text = String::new();
    let mut inside_tag = false;
    for c in content.chars() {
        if c == '<' {
            inside_tag = true;
        } else if c == '>' {
            inside_tag = false;
        } else if !inside_tag {
            text.push(c);
        }
    }
    
    let text = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
        
    Ok(text)
}

fn extract_pptx_text(file_path: &str) -> Result<String, anyhow::Error> {
    let file = std::fs::File::open(file_path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    let mut text = String::new();
    
    let mut slide_num = 1;
    loop {
        let slide_path = format!("ppt/slides/slide{}.xml", slide_num);
        let mut xml_file = match archive.by_name(&slide_path) {
            Ok(f) => f,
            Err(_) => break,
        };
        
        let mut content = String::new();
        let _ = xml_file.read_to_string(&mut content);
        
        let mut slide_text = String::new();
        let mut inside_tag = false;
        for c in content.chars() {
            if c == '<' {
                inside_tag = true;
            } else if c == '>' {
                inside_tag = false;
            } else if !inside_tag {
                slide_text.push(c);
            }
        }
        
        text.push_str(&format!("\n--- Slide {} ---\n", slide_num));
        text.push_str(&slide_text);
        
        slide_num += 1;
    }
    
    let text = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
        
    if text.is_empty() {
        return Err(anyhow::anyhow!("No slide content found"));
    }
        
    Ok(text)
}

fn render_hex_dump(content: &[u8]) -> String {
    let mut dump = String::new();
    let limit = std::cmp::min(content.len(), 8192);
    for (i, chunk) in content[..limit].chunks(16).enumerate() {
        let offset = i * 16;
        let hex: Vec<String> = chunk.iter().map(|b| format!("{:02X}", b)).collect();
        let mut hex_str = hex.join(" ");
        if chunk.len() < 16 {
            let padding = (16 - chunk.len()) * 3;
            hex_str.push_str(&" ".repeat(padding));
        }
        let ascii: String = chunk.iter().map(|&b| {
            if b >= 32 && b <= 126 { b as char } else { '.' }
        }).collect();
        
        dump.push_str(&format!("{:08X}  {:47}  |{}|\n", 
            offset, hex_str, ascii));
    }
    if content.len() > limit {
        dump.push_str(&format!("\n[File truncated - first {} bytes shown]", limit));
    }
    dump
}

fn render_html_preview_page(metadata: &PreviewMetadata, file_path: &str, content: &[u8]) -> String {
    let raw_code = match String::from_utf8(content.to_vec()) {
        Ok(s) => s,
        Err(_) => "Binary content / Invalid UTF-8".to_string()
    };
    let parent_path = Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy();
    let encoded_path = urlencoding::encode(file_path);
    
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>HTML Preview: {0}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Fira+Code:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/styles/github-dark.min.css" rel="stylesheet">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.7.0/highlight.min.js"></script>
    <style>
        :root {{
            --primary: #3b82f6;
            --bg: #0f172a;
            --card-bg: #1e293b;
            --border: #334155;
            --text: #f8fafc;
            --text-secondary: #94a3b8;
        }}
        body {{
            background: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            margin: 0;
            padding: 0;
            height: 100vh;
            display: flex;
            flex-direction: column;
            overflow: hidden;
        }}
        .preview-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: var(--card-bg);
            border-bottom: 1px solid var(--border);
            padding: 0.75rem 1.5rem;
            z-index: 10;
        }}
        .preview-title-container {{
            display: flex;
            flex-direction: column;
        }}
        .preview-title {{
            font-size: 1.1rem;
            font-weight: 600;
        }}
        .preview-info {{
            color: var(--text-secondary);
            font-size: 0.75rem;
            margin-top: 0.15rem;
        }}
        .preview-controls {{
            display: flex;
            align-items: center;
            gap: 1rem;
        }}
        .view-toggle {{
            display: flex;
            background: rgba(0, 0, 0, 0.25);
            border: 1px solid var(--border);
            border-radius: 0.5rem;
            padding: 0.25rem;
        }}
        .toggle-btn {{
            background: transparent;
            border: none;
            color: var(--text-secondary);
            padding: 0.35rem 1rem;
            border-radius: 0.375rem;
            font-size: 0.85rem;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .toggle-btn.active {{
            background: var(--primary);
            color: white;
        }}
        .preview-actions {{
            display: flex;
            gap: 0.5rem;
        }}
        .preview-btn {{
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border);
            color: var(--text);
            text-decoration: none;
            padding: 0.4rem 0.85rem;
            border-radius: 0.375rem;
            font-size: 0.85rem;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .preview-btn:hover {{
            background: rgba(255, 255, 255, 0.1);
        }}
        .preview-btn-primary {{
            background: var(--primary);
            border-color: var(--primary);
        }}
        .preview-btn-primary:hover {{
            background: #2563eb;
        }}
        .content-area {{
            flex: 1;
            position: relative;
            width: 100%;
            height: calc(100vh - 60px);
        }}
        .view-pane {{
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            display: none;
        }}
        .view-pane.active {{
            display: block;
        }}
        iframe {{
            width: 100%;
            height: 100%;
            border: none;
            background: white;
        }}
        .code-container {{
            background: #1e1e1e;
            height: 100%;
            overflow: auto;
            margin: 0;
        }}
        pre {{
            margin: 0;
            padding: 1.5rem;
        }}
        code {{
            font-family: 'Fira Code', monospace !important;
            font-size: 0.9rem !important;
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div class="preview-title-container">
            <div class="preview-title">{0}</div>
            <div class="preview-info">{1} bytes - {2}</div>
        </div>
        <div class="preview-controls">
            <div class="view-toggle">
                <button class="toggle-btn active" id="btn-rendered" onclick="switchView('rendered')">Rendered Page</button>
                <button class="toggle-btn" id="btn-raw" onclick="switchView('raw')">View Raw Code</button>
            </div>
            <div class="preview-actions">
                <a href="/?p={3}" class="preview-btn">Back to folder</a>
                <a href="/download?p={4}" class="preview-btn preview-btn-primary">Download</a>
            </div>
        </div>
    </div>
    
    <div class="content-area">
        <div class="view-pane active" id="pane-rendered">
            <iframe src="/raw?p={4}" sandbox="allow-same-origin allow-scripts allow-forms"></iframe>
        </div>
        <div class="view-pane" id="pane-raw">
            <div class="code-container">
                <pre><code class="language-html">{5}</code></pre>
            </div>
        </div>
    </div>

    <script>
        hljs.highlightAll();
        
        function switchView(view) {{
            document.querySelectorAll('.toggle-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.view-pane').forEach(p => p.classList.remove('active'));
            
            if (view === 'rendered') {{
                document.getElementById('btn-rendered').classList.add('active');
                document.getElementById('pane-rendered').classList.add('active');
            }} else {{
                document.getElementById('btn-raw').classList.add('active');
                document.getElementById('pane-raw').classList.add('active');
            }}
        }}
    </script>
</body>
</html>"#,
        metadata.name,
        metadata.size,
        metadata.content_type,
        parent_path,
        encoded_path,
        htmlescape::encode_minimal(&raw_code)
    )
}


