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
use log::{error, info};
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
    
    match fs::metadata(drive_path) {
        Ok(_) => {
            // Try to get actual space using a file in the drive
            if let Ok(entries) = fs::read_dir(drive_path) {
                for entry in entries.flatten().take(1) {
                    if let Ok(metadata) = entry.metadata() {
                        // This is a simplified approach
                        // Real implementation would use GetDiskFreeSpaceEx Windows API
                        return (1_000_000_000_000, 500_000_000_000); // Placeholder
                    }
                }
            }
        }
        Err(_) => {}
    }
    (0, 0)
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
    if !is_authenticated(&req) {
        return HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish();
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

// Add authentication check function
fn is_authenticated(req: &HttpRequest) -> bool {
    if let Some(cookie) = req.cookie("ztl_session") {
        return cookie.value() == "authenticated";
    }
    false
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
        "vue" | "sh" | "bash" | "zsh" | "fish" | "css" | "scss" | "less" | "sass" | "html" | "htm" | 
        "xml" | "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "cfg" | "sql" | "graphql" | "swift" |
        "kt" | "kts" | "gradle" | "m" | "mm" | "cs" | "fs" | "fsx" | "pl" | "r" | "dart" | "lua" => PreviewType::Code,
        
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
        PreviewType::Code | PreviewType::Text => size < 10 * 1024 * 1024, // 10MB limit for text files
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
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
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
            
            PreviewType::Pdf => {
                // For PDFs, use PDF.js viewer
                Ok(HttpResponse::Ok()
                        .content_type("text/html; charset=utf-8")
                    .body(render_pdf_preview_page(&preview_metadata, file_path)))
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
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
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
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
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
        
        // Stream file content to disk
        while let Some(chunk) = field.next().await {
            let data = match chunk {
                Ok(d) => d,
                Err(e) => {
                    error!("Error reading chunk: {}", e);
                    return Ok(fs.error_page(500, "Upload failed: error reading data"));
                }
            };
            
            if let Err(e) = file.write_all(&data).await {
                error!("Error writing file: {}", e);
                return Ok(fs.error_page(500, "Upload failed: error saving file"));
            }
        }
    }
    
    // Redirect back to the directory page
    Ok(HttpResponse::SeeOther()
        .append_header(("Location", format!("/?p={}", urlencoding::encode(&path))))
        .finish())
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
    </style>
</head>
<body>
    <div class="container">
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
            <div class="card folder-card">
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
        "#, urlencoding::encode(&dir.path), dir.name, date_display, urlencoding::encode(&dir.path)));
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
            
        files_html.push_str(&format!(r#"
            <div class="card file-card" id="file-{}">
                <div class="card-header">
                    <div class="card-icon">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M13,9V3.5L18.5,9M6,2C4.89,2 4,2.89 4,4V20A2,2 0 0,0 6,22H18A2,2 0 0,0 20,20V8L14,2H6Z"/>
                        </svg>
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
                    <a href="/preview?p={}" class="btn btn-primary preview-btn">
                        <svg class="btn-icon" viewBox="0 0 24 24">
                            <path fill="currentColor" d="M12,9A3,3 0 0,0 9,12A3,3 0 0,0 12,15A3,3 0 0,0 15,12A3,3 0 0,0 12,9M12,17A5,5 0 0,1 7,12A5,5 0 0,1 12,7A5,5 0 0,1 17,12A5,5 0 0,1 12,17M12,4.5C7,4.5 2.73,7.61 1,12C2.73,16.39 7,19.5 12,19.5C17,19.5 21.27,16.39 23,12C21.27,7.61 17,4.5 12,4.5Z" />
                        </svg>
                        Preview
                    </a>
                    <div class="download-progress"></div>
                </div>
            </div>
        "#, 
        file.name,
        extension.to_uppercase(),
        file.name, 
        size_display, 
        date_display, 
        urlencoding::encode(&file.path), 
        file.name,
        file.size.replace(" bytes", "").replace(" KB", "000").replace(" MB", "000000").trim(),
        urlencoding::encode(&file.path)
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
    if !is_authenticated(&req) {
        return Ok(HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish());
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

fn render_pdf_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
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
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{0}</div>
            <div class="preview-info">{1} bytes - {2}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={3}" class="preview-btn">Back to folder</a>
            <a href="/download?p={4}" class="preview-btn">Download</a>
        </div>
    </div>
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
    <script>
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
        urlencoding::encode(file_path)
    )
}

fn render_office_preview_page(metadata: &PreviewMetadata, file_path: &str) -> String {
    format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Document Preview: {0}</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&display=swap" rel="stylesheet">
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
            border: none;
            cursor: pointer;
        }}
        .preview-btn:hover {{
            opacity: 0.9;
        }}
        .preview-container {{
            flex: 1;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 2rem;
            background: rgba(0, 0, 0, 0.2);
            border-radius: 0.5rem;
            text-align: center;
        }}
        .preview-icon {{
            font-size: 4rem;
            margin-bottom: 1rem;
            color: var(--primary);
        }}
        .preview-message {{
            margin-bottom: 2rem;
            color: var(--text-secondary);
        }}
        .preview-actions-large {{
            display: flex;
            gap: 1rem;
        }}
        .preview-btn-large {{
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.5rem;
            padding: 1.5rem;
            border-radius: 0.5rem;
            background: rgba(59, 130, 246, 0.1);
            border: 1px solid rgba(59, 130, 246, 0.2);
            color: var(--text);
            text-decoration: none;
            transition: all 0.2s;
        }}
        .preview-btn-large:hover {{
            background: rgba(59, 130, 246, 0.2);
            transform: translateY(-2px);
        }}
        .preview-btn-icon {{
            font-size: 2rem;
            margin-bottom: 0.5rem;
        }}
        .preview-btn-text {{
            font-size: 0.875rem;
            color: var(--text-secondary);
        }}
    </style>
</head>
<body>
    <div class="preview-header">
        <div>
            <div class="preview-title">{0}</div>
            <div class="preview-info">{1} bytes - {2}</div>
        </div>
        <div class="preview-actions">
            <a href="/?p={3}" class="preview-btn">Back to folder</a>
        </div>
    </div>
    <div class="preview-container">
        <div class="preview-icon"></div>
        <div class="preview-message">
            This file type requires an external application to view.<br>
            Please choose an option below:
        </div>
        <div class="preview-actions-large">
            <a href="/download?p={4}" class="preview-btn-large" download>
                <div class="preview-btn-icon"></div>
                <div class="preview-btn-text">Download and open with your default application</div>
            </a>
        </div>
    </div>
</body>
</html>"#,
        metadata.name,
        metadata.size,
        metadata.content_type,
        Path::new(file_path).parent().unwrap_or(Path::new("/")).to_string_lossy(),
        urlencoding::encode(file_path)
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

