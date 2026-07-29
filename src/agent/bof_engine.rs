//! # BOF Engine  Cobalt Strike Compatible Object File Loader
//! 
//! BOF (Beacon Object File) is Cobalt Strike's mechanism for running small C
//! programs inside the agent process without spawning a new process. It's
//! essentially a COFF (Common Object File Format) loader that resolves imports
//! at runtime and executes the code in-process.
//! 
//! ## Why BOFs?
//! 
//! 1. **No new process**  Everything runs in our existing process
//! 2. **Tiny payloads**  BOFs are typically 2-10KB compiled objects
//! 3. **Cobalt Strike compatible**  Reuse the massive BOF ecosystem
//! 4. **Custom tooling**  Write quick C tools without full compilation
//! 
//! ## How It Works
//! 
//! ```text
//!   .obj file (COFF)
//!   
//!   | .text section |-> Map to RWX memory
//!   | .data section |-> Map to RW memory
//!   | .rdata section|-> Map to R memory
//!   | Relocations   |-> Fix up addresses
//!   | Symbol table  |-> Resolve imports
//!   
//!         |
//!         v
//!   Import Resolution:
//!   "BeaconPrintf"   Our Rust implementation
//!   "kernel32$CreateFileA"  GetProcAddress(kernel32, "CreateFileA")
//!   "ntdll$NtClose"  GetProcAddress(ntdll, "NtClose")
//!         |
//!         v
//!   Execute entry("go")  capture output  free memory
//! ```
//! 
//! ## Beacon API Bridge
//! 
//! We implement the Beacon API functions in Rust so BOFs can call them:
//! - `BeaconPrintf`  Print formatted output
//! - `BeaconOutput`  Send output to operator
//! - `BeaconDataParse`  Parse argument data
//! - `BeaconDataExtract`  Extract strings from argument data
//! - `BeaconDataInt`  Extract integers from argument data
//! 
//! ## Async BOF Support
//! 
//! Long-running BOFs can be executed asynchronously on a background thread.
//! The operator gets notified when the BOF completes with its output.

#![allow(non_snake_case)]
#![allow(non_camel_case_types)]
// BOF engine is a Windows-only COFF loader.
// Items appear unused on Linux/macOS cross-compilation — that is expected.
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use log::{info, warn, error, debug};
use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

// 
// COFF STRUCTURES
// 

/// COFF file header (20 bytes)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct CoffHeader {
    /// Machine type (0x14c = i386, 0x8664 = AMD64)
    pub machine: u16,
    /// Number of sections
    pub number_of_sections: u16,
    /// Time stamp
    pub time_date_stamp: u32,
    /// Pointer to symbol table
    pub pointer_to_symbol_table: u32,
    /// Number of symbols
    pub number_of_symbols: u32,
    /// Size of optional header (usually 0 for .obj files)
    pub size_of_optional_header: u16,
    /// Characteristics
    pub characteristics: u16,
}

/// COFF section header (40 bytes)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct CoffSectionHeader {
    /// Section name (8 bytes, null-padded)
    pub name: [u8; 8],
    /// Virtual size
    pub virtual_size: u32,
    /// Virtual address
    pub virtual_address: u32,
    /// Size of raw data
    pub size_of_raw_data: u32,
    /// Pointer to raw data
    pub pointer_to_raw_data: u32,
    /// Pointer to relocations
    pub pointer_to_relocations: u32,
    /// Pointer to line numbers
    pub pointer_to_linenumbers: u32,
    /// Number of relocations
    pub number_of_relocations: u16,
    /// Number of line numbers
    pub number_of_linenumbers: u16,
    /// Section characteristics (flags)
    pub characteristics: u32,
}

impl CoffSectionHeader {
    /// Get section name as string
    pub fn name_str(&self) -> String {
        let name_bytes = &self.name;
        let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
        String::from_utf8_lossy(&name_bytes[..end]).to_string()
    }
    
    /// Check if section is executable
    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x20000000 != 0 // IMAGE_SCN_MEM_EXECUTE
    }
    
    /// Check if section is writable
    pub fn is_writable(&self) -> bool {
        self.characteristics & 0x80000000 != 0 // IMAGE_SCN_MEM_WRITE
    }
    
    /// Check if section contains code
    pub fn contains_code(&self) -> bool {
        self.characteristics & 0x00000020 != 0 // IMAGE_SCN_CNT_CODE
    }
    
    /// Check if section contains initialized data
    pub fn contains_data(&self) -> bool {
        self.characteristics & 0x00000040 != 0 // IMAGE_SCN_CNT_INITIALIZED_DATA
    }
}

/// COFF symbol table entry (18 bytes)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct CoffSymbol {
    /// Symbol name (or index into string table)
    pub name: [u8; 8],
    /// Value
    pub value: u32,
    /// Section number (1-based, 0=external, -1=absolute, -2=debug)
    pub section_number: i16,
    /// Type
    pub symbol_type: u16,
    /// Storage class
    pub storage_class: u8,
    /// Number of auxiliary symbols
    pub number_of_aux_symbols: u8,
}

impl CoffSymbol {
    /// Get symbol name, resolving from string table if needed
    pub fn name_str(&self, string_table: &[u8]) -> String {
        // If first 4 bytes are zero, name is in string table
        if self.name[0] == 0 && self.name[1] == 0 && self.name[2] == 0 && self.name[3] == 0 {
            // Offset into string table is in bytes 4-7
            let offset = u32::from_le_bytes([
                self.name[4], self.name[5], self.name[6], self.name[7]
            ]) as usize;
            
            if offset < string_table.len() {
                let end = string_table[offset..].iter()
                    .position(|&b| b == 0)
                    .unwrap_or(string_table.len() - offset);
                return String::from_utf8_lossy(&string_table[offset..offset + end]).to_string();
            }
            return "<invalid>".to_string();
        }
        
        // Name is inline (up to 8 bytes)
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        String::from_utf8_lossy(&self.name[..end]).to_string()
    }
    
    /// Check if this is an external (imported) symbol
    pub fn is_external(&self) -> bool {
        self.storage_class == 2 // IMAGE_SYM_CLASS_EXTERNAL
    }
    
    /// Check if this is a function symbol
    pub fn is_function(&self) -> bool {
        self.symbol_type == 0x20 // DTYPE_FUNCTION
    }
}

/// COFF relocation entry (10 bytes)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct CoffRelocation {
    /// RVA of the relocation
    pub virtual_address: u32,
    /// Symbol table index
    pub symbol_table_index: u32,
    /// Relocation type
    pub reloc_type: u16,
}

// Relocation type constants (AMD64)
const IMAGE_REL_AMD64_ADDR64: u16 = 0x0001;
const IMAGE_REL_AMD64_ADDR32NB: u16 = 0x0003;
const IMAGE_REL_AMD64_REL32: u16 = 0x0004;
const IMAGE_REL_AMD64_REL32_1: u16 = 0x0005;
const IMAGE_REL_AMD64_REL32_2: u16 = 0x0006;
const IMAGE_REL_AMD64_REL32_3: u16 = 0x0007;
const IMAGE_REL_AMD64_REL32_4: u16 = 0x0008;
const IMAGE_REL_AMD64_REL32_5: u16 = 0x0009;

// Relocation type constants (i386)
const IMAGE_REL_I386_DIR32: u16 = 0x0006;
const IMAGE_REL_I386_REL32: u16 = 0x0014;

// Machine type constants
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;

// 
// BEACON API  BRIDGE FUNCTIONS
// 

/// Buffer for Beacon API output capture
/// BOFs write their output here via BeaconPrintf/BeaconOutput
/// Thread-safe via Mutex to prevent UB when multiple BOFs run concurrently
static BEACON_OUTPUT_BUFFER: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

/// Beacon data parser state (for BOF argument parsing)
#[repr(C)]
pub struct BeaconDataParser {
    /// Pointer to the data buffer
    pub original: *const u8,
    /// Current read pointer
    pub buffer: *const u8,
    /// Remaining bytes
    pub length: i32,
    /// Total size
    pub size: i32,
}

/// Callback type for BeaconOutput
pub type BeaconOutputCallback = extern "C" fn(callbackType: i32, data: *const u8, len: i32);

/// Initialize the Beacon API function table
/// Returns a map of function name  function pointer for symbol resolution
pub fn get_beacon_api_table() -> HashMap<String, usize> {
    let mut table = HashMap::new();
    
    table.insert("BeaconPrintf".to_string(), beacon_printf as usize);
    table.insert("BeaconOutput".to_string(), beacon_output as usize);
    table.insert("BeaconDataParse".to_string(), beacon_data_parse as usize);
    table.insert("BeaconDataExtract".to_string(), beacon_data_extract as usize);
    table.insert("BeaconDataInt".to_string(), beacon_data_int as usize);
    table.insert("BeaconDataShort".to_string(), beacon_data_short as usize);
    table.insert("BeaconDataLength".to_string(), beacon_data_length as usize);
    table.insert("BeaconFormatAlloc".to_string(), beacon_format_alloc as usize);
    table.insert("BeaconFormatFree".to_string(), beacon_format_free as usize);
    table.insert("BeaconFormatPrintf".to_string(), beacon_format_printf as usize);
    table.insert("BeaconFormatToString".to_string(), beacon_format_to_string as usize);
    table.insert("BeaconFormatAppend".to_string(), beacon_format_append as usize);
    table.insert("BeaconFormatInt".to_string(), beacon_format_int as usize);
    table.insert("BeaconUseToken".to_string(), beacon_use_token as usize);
    table.insert("BeaconRevertToken".to_string(), beacon_revert_token as usize);
    table.insert("BeaconIsAdmin".to_string(), beacon_is_admin as usize);
    table.insert("BeaconGetSpawnTo".to_string(), beacon_get_spawn_to as usize);
    table.insert("BeaconInjectProcess".to_string(), beacon_inject_process as usize);
    table.insert("BeaconCleanupProcess".to_string(), beacon_cleanup_process as usize);
    table.insert("toWideChar".to_string(), to_wide_char as usize);
    
    table
}

//  Beacon API function implementations 

extern "C" fn beacon_printf(_callback_type: i32, fmt: *const u8) {
    if !fmt.is_null() {
        unsafe {
            let c_str = std::ffi::CStr::from_ptr(fmt as *const std::os::raw::c_char);
            if let Ok(s) = c_str.to_str() {
                if let Ok(mut buf) = BEACON_OUTPUT_BUFFER.lock() {
                    buf.extend_from_slice(s.as_bytes());
                    buf.push(b'\n');
                }
            }
        }
    }
}

extern "C" fn beacon_output(_callback_type: i32, data: *const u8, len: i32) {
    if !data.is_null() && len > 0 {
        unsafe {
            let slice = std::slice::from_raw_parts(data, len as usize);
            if let Ok(mut buf) = BEACON_OUTPUT_BUFFER.lock() {
                buf.extend_from_slice(slice);
            }
        }
    }
}

extern "C" fn beacon_data_parse(parser: *mut BeaconDataParser, buffer: *const u8, size: i32) {
    unsafe {
        if !parser.is_null() {
            (*parser).original = buffer;
            (*parser).buffer = buffer;
            (*parser).length = size;
            (*parser).size = size;
        }
    }
}

extern "C" fn beacon_data_extract(parser: *mut BeaconDataParser, size: *mut i32) -> *const u8 {
    unsafe {
        if parser.is_null() || (*parser).length < 4 {
            if !size.is_null() { *size = 0; }
            return std::ptr::null();
        }
        
        // Read 4-byte length prefix
        let len = *((*parser).buffer as *const i32);
        (*parser).buffer = (*parser).buffer.add(4);
        (*parser).length -= 4;
        
        if len > 0 && len <= (*parser).length {
            let ptr = (*parser).buffer;
            (*parser).buffer = (*parser).buffer.add(len as usize);
            (*parser).length -= len;
            if !size.is_null() { *size = len; }
            return ptr;
        }
        
        if !size.is_null() { *size = 0; }
        std::ptr::null()
    }
}

extern "C" fn beacon_data_int(parser: *mut BeaconDataParser) -> i32 {
    unsafe {
        if parser.is_null() || (*parser).length < 4 {
            return 0;
        }
        let val = *((*parser).buffer as *const i32);
        (*parser).buffer = (*parser).buffer.add(4);
        (*parser).length -= 4;
        // Network byte order (big-endian)
        i32::from_be(val)
    }
}

extern "C" fn beacon_data_short(parser: *mut BeaconDataParser) -> i16 {
    unsafe {
        if parser.is_null() || (*parser).length < 2 {
            return 0;
        }
        let val = *((*parser).buffer as *const i16);
        (*parser).buffer = (*parser).buffer.add(2);
        (*parser).length -= 2;
        i16::from_be(val)
    }
}

extern "C" fn beacon_data_length(parser: *mut BeaconDataParser) -> i32 {
    unsafe {
        if parser.is_null() { 0 } else { (*parser).length }
    }
}

extern "C" fn beacon_format_alloc(_format: *mut std::ffi::c_void, _maxsz: i32) {
    // Allocate format buffer  simplified implementation
}

extern "C" fn beacon_format_free(_format: *mut std::ffi::c_void) {
    // Free format buffer
}

extern "C" fn beacon_format_printf(_format: *mut std::ffi::c_void, _fmt: *const u8) {
    // Printf into format buffer (variadic args handled by format buffer)
}

extern "C" fn beacon_format_to_string(_format: *mut std::ffi::c_void, _size: *mut i32) -> *const u8 {
    std::ptr::null()
}

extern "C" fn beacon_format_append(_format: *mut std::ffi::c_void, _data: *const u8, _len: i32) {
    // Append to format buffer
}

extern "C" fn beacon_format_int(_format: *mut std::ffi::c_void, _value: i32) {
    // Append int to format buffer
}

extern "C" fn beacon_use_token(_token: *mut std::ffi::c_void) -> i32 {
    0
}

extern "C" fn beacon_revert_token() {
    // Revert to original token
}

extern "C" fn beacon_is_admin() -> i32 {
    #[cfg(target_os = "windows")]
    {
        // Check if running as admin
        0 // placeholder
    }
    #[cfg(not(target_os = "windows"))]
    { 0 }
}

extern "C" fn beacon_get_spawn_to(_x86: i32, _buffer: *mut u8, _length: i32) {
    // Get process to spawn into
}

extern "C" fn beacon_inject_process(
    _hProc: *mut std::ffi::c_void,
    _pid: i32,
    _payload: *const u8,
    _p_len: i32,
    _offset: i32,
    _arg: *const u8,
    _a_len: i32,
) {
    // Inject payload into process
}

extern "C" fn beacon_cleanup_process(_info: *mut std::ffi::c_void) {
    // Cleanup process injection
}

extern "C" fn to_wide_char(src: *const u8, dst: *mut u16, max: i32) -> i32 {
    unsafe {
        if src.is_null() || dst.is_null() { return 0; }
        let c_str = std::ffi::CStr::from_ptr(src as *const std::os::raw::c_char);
        if let Ok(s) = c_str.to_str() {
            let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
            let copy_len = wide.len().min(max as usize);
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, copy_len);
            return copy_len as i32;
        }
        0
    }
}

// 
// BOF EXECUTION RESULT
// 

/// Result of BOF execution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BofExecResult {
    /// Whether execution succeeded
    pub success: bool,
    /// Captured output from BeaconPrintf/BeaconOutput
    pub output: String,
    /// BOF name
    pub bof_name: String,
    /// Execution time in milliseconds
    pub execution_time_ms: u64,
    /// Error message if failed
    pub error: Option<String>,
    /// Number of sections loaded
    pub sections_loaded: usize,
    /// Number of symbols resolved
    pub symbols_resolved: usize,
    /// Number of relocations applied
    pub relocations_applied: usize,
}

impl BofExecResult {
    /// Format for Telegram
    pub fn to_telegram_message(&self) -> String {
        let status = if self.success { "" } else { "" };
        let mut msg = format!(
            "{} BOF: {} ({}ms)\n Sections: {} | Symbols: {} | Relocs: {}\n",
            status, self.bof_name, self.execution_time_ms,
            self.sections_loaded, self.symbols_resolved, self.relocations_applied,
        );
        
        if !self.output.is_empty() {
            let output = if self.output.len() > 3200 {
                format!("{}...\n[Truncated: {} bytes]", &self.output[..3200], self.output.len())
            } else {
                self.output.clone()
            };
            msg.push_str(&format!("\n Output:\n```\n{}\n```", output));
        }
        
        if let Some(ref err) = self.error {
            msg.push_str(&format!("\n Error: {}", err));
        }
        
        msg
    }
}

// 
// PARSED COFF  INTERMEDIATE REPRESENTATION
// 

/// A fully parsed COFF object ready for execution
struct ParsedCoff {
    header: CoffHeader,
    sections: Vec<CoffSectionHeader>,
    symbols: Vec<CoffSymbol>,
    string_table: Vec<u8>,
    relocations: HashMap<usize, Vec<CoffRelocation>>, // section_index  relocations
    raw_data: Vec<u8>, // Original file bytes
    is_x64: bool,
}

impl ParsedCoff {
    /// Parse a COFF object from raw bytes
    fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < std::mem::size_of::<CoffHeader>() {
            return Err("File too small for COFF header".to_string());
        }

        // Parse header
        let header: CoffHeader = unsafe {
            std::ptr::read_unaligned(data.as_ptr() as *const CoffHeader)
        };

        // Validate machine type
        let is_x64 = match header.machine {
            IMAGE_FILE_MACHINE_AMD64 => true,
            IMAGE_FILE_MACHINE_I386 => false,
            other => return Err(format!("Unsupported machine type: 0x{:04X}", other)),
        };

        let h_machine = header.machine;
        let h_sections = header.number_of_sections;
        let h_symbols = header.number_of_symbols;
        debug!("[BOF] COFF: machine={}, sections={}, symbols={}, x64={}",
               h_machine, h_sections, h_symbols, is_x64);

        // Parse section headers
        let sections_offset = std::mem::size_of::<CoffHeader>() + header.size_of_optional_header as usize;
        let mut sections = Vec::new();
        
        for i in 0..header.number_of_sections as usize {
            let offset = sections_offset + i * std::mem::size_of::<CoffSectionHeader>();
            if offset + std::mem::size_of::<CoffSectionHeader>() > data.len() {
                return Err(format!("Section {} header extends beyond file", i));
            }
            let section: CoffSectionHeader = unsafe {
                std::ptr::read_unaligned(data.as_ptr().add(offset) as *const CoffSectionHeader)
            };
            let s_raw_data = section.size_of_raw_data;
            let s_chars = section.characteristics;
            debug!("[BOF] Section {}: '{}' size={} chars=0x{:08X}", 
                   i, section.name_str(), s_raw_data, s_chars);
            sections.push(section);
        }

        // Parse symbol table
        let sym_offset = header.pointer_to_symbol_table as usize;
        let sym_count = header.number_of_symbols as usize;
        let sym_size = 18; // sizeof(CoffSymbol)
        let mut symbols = Vec::new();
        
        if sym_offset > 0 && sym_offset + sym_count * sym_size <= data.len() {
            for i in 0..sym_count {
                let offset = sym_offset + i * sym_size;
                let symbol: CoffSymbol = unsafe {
                    std::ptr::read_unaligned(data.as_ptr().add(offset) as *const CoffSymbol)
                };
                symbols.push(symbol);
            }
        }

        // Parse string table (immediately after symbol table)
        let str_table_offset = sym_offset + sym_count * sym_size;
        let string_table = if str_table_offset + 4 <= data.len() {
            let str_table_size = u32::from_le_bytes([
                data[str_table_offset],
                data[str_table_offset + 1],
                data[str_table_offset + 2],
                data[str_table_offset + 3],
            ]) as usize;
            
            let end = (str_table_offset + str_table_size).min(data.len());
            data[str_table_offset..end].to_vec()
        } else {
            Vec::new()
        };

        // Parse relocations per section
        let mut relocations = HashMap::new();
        for (si, section) in sections.iter().enumerate() {
            if section.number_of_relocations > 0 && section.pointer_to_relocations > 0 {
                let reloc_offset = section.pointer_to_relocations as usize;
                let reloc_size = 10; // sizeof(CoffRelocation)
                let mut section_relocs = Vec::new();
                
                for ri in 0..section.number_of_relocations as usize {
                    let offset = reloc_offset + ri * reloc_size;
                    if offset + reloc_size <= data.len() {
                        let reloc: CoffRelocation = unsafe {
                            std::ptr::read_unaligned(data.as_ptr().add(offset) as *const CoffRelocation)
                        };
                        section_relocs.push(reloc);
                    }
                }
                
                relocations.insert(si, section_relocs);
            }
        }

        Ok(ParsedCoff {
            header,
            sections,
            symbols,
            string_table,
            relocations,
            raw_data: data.to_vec(),
            is_x64,
        })
    }
    
    /// Find the "go" entry point symbol (BOF entry)
    fn find_entry_point(&self) -> Option<(usize, u32)> {
        for symbol in &self.symbols {
            let name = symbol.name_str(&self.string_table);
            // BOF entry point is "go" or "_go" (with underscore for 32-bit)
            if name == "go" || name == "_go" {
                if symbol.section_number > 0 {
                    return Some((symbol.section_number as usize - 1, symbol.value));
                }
            }
        }
        None
    }
}

// 
// BOF ENGINE  THE MAIN LOADER
// 

/// The BOF/COFF execution engine
/// 
/// Loads, resolves, and executes COFF object files in-process.
/// Compatible with Cobalt Strike BOFs.
pub struct BofEngine {
    /// Beacon API function table
    beacon_api: HashMap<String, usize>,
    /// DLL handle cache (avoid repeated LoadLibrary calls)
    dll_cache: HashMap<String, usize>,
    /// Number of BOFs executed
    exec_count: u64,
    /// Whether the engine is initialized
    initialized: bool,
}

impl BofEngine {
    /// Create a new BOF engine
    pub fn new() -> Self {
        let beacon_api = get_beacon_api_table();
        info!("[BOF] Engine initialized with {} Beacon API functions", beacon_api.len());
        
        Self {
            beacon_api,
            dll_cache: HashMap::new(),
            exec_count: 0,
            initialized: true,
        }
    }

    /// Execute a BOF from raw COFF bytes
    pub fn execute(&mut self, object_bytes: &[u8], bof_name: &str, args: &[u8]) -> BofExecResult {
        let start_time = std::time::Instant::now();
        
        info!("[BOF] Loading '{}' ({} bytes, {} bytes args)", 
              bof_name, object_bytes.len(), args.len());

        // Clear output buffer
        if let Ok(mut buf) = BEACON_OUTPUT_BUFFER.lock() {
            buf.clear();
        }

        // Parse COFF
        let coff = match ParsedCoff::parse(object_bytes) {
            Ok(c) => c,
            Err(e) => {
                return BofExecResult {
                    success: false,
                    output: String::new(),
                    bof_name: bof_name.to_string(),
                    execution_time_ms: start_time.elapsed().as_millis() as u64,
                    error: Some(format!("COFF parse error: {}", e)),
                    sections_loaded: 0,
                    symbols_resolved: 0,
                    relocations_applied: 0,
                };
            }
        };

        // Find entry point
        let (entry_section, entry_offset) = match coff.find_entry_point() {
            Some(ep) => ep,
            None => {
                return BofExecResult {
                    success: false,
                    output: String::new(),
                    bof_name: bof_name.to_string(),
                    execution_time_ms: start_time.elapsed().as_millis() as u64,
                    error: Some("No 'go' entry point found in COFF object".to_string()),
                    sections_loaded: coff.sections.len(),
                    symbols_resolved: 0,
                    relocations_applied: 0,
                };
            }
        };

        debug!("[BOF] Entry point 'go' at section {} offset 0x{:X}", entry_section, entry_offset);

        // Execute on Windows via memory mapping
        #[cfg(target_os = "windows")]
        {
            let result = self.execute_windows(&coff, entry_section, entry_offset, args, bof_name);
            self.exec_count += 1;
            
            let elapsed = start_time.elapsed().as_millis() as u64;
            
            match result {
                Ok((output, stats)) => {
                    info!("[BOF]  '{}' completed in {}ms", bof_name, elapsed);
                    BofExecResult {
                        success: true,
                        output,
                        bof_name: bof_name.to_string(),
                        execution_time_ms: elapsed,
                        error: None,
                        sections_loaded: stats.0,
                        symbols_resolved: stats.1,
                        relocations_applied: stats.2,
                    }
                }
                Err(e) => {
                    error!("[BOF]  '{}' failed: {}", bof_name, e);
                    BofExecResult {
                        success: false,
                        output: String::new(),
                        bof_name: bof_name.to_string(),
                        execution_time_ms: elapsed,
                        error: Some(e),
                        sections_loaded: coff.sections.len(),
                        symbols_resolved: 0,
                        relocations_applied: 0,
                    }
                }
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            BofExecResult {
                success: false,
                output: String::new(),
                bof_name: bof_name.to_string(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                error: Some("BOF execution only supported on Windows".to_string()),
                sections_loaded: coff.sections.len(),
                symbols_resolved: 0,
                relocations_applied: 0,
            }
        }
    }

    /// Windows BOF execution  allocate, map, resolve, execute, free
    #[cfg(target_os = "windows")]
    fn execute_windows(
        &mut self,
        coff: &ParsedCoff,
        entry_section: usize,
        entry_offset: u32,
        args: &[u8],
        bof_name: &str,
    ) -> Result<(String, (usize, usize, usize)), String> {
        use crate::native::direct_syscall;
        
        let mut symbols_resolved = 0;
        let mut relocations_applied = 0;

        // Step 1: Map sections to memory
        let mut section_bases: Vec<*mut u8> = Vec::new();
        
        for (i, section) in coff.sections.iter().enumerate() {
            let size = section.size_of_raw_data as usize;
            if size == 0 {
                section_bases.push(std::ptr::null_mut());
                continue;
            }

            // Determine memory protection
            let protect = if section.is_executable() {
                direct_syscall::PAGE_EXECUTE_READWRITE
            } else {
                direct_syscall::PAGE_READWRITE
            };

            // Allocate memory for this section
            let current_process = -1isize as *mut std::ffi::c_void; // NtCurrentProcess
            let base = direct_syscall::allocate_memory(current_process, size, protect)
                .map_err(|e| format!("Failed to allocate section {}: NTSTATUS 0x{:08X}", i, e as u32))?;

            // Copy section data
            let data_offset = section.pointer_to_raw_data as usize;
            if data_offset + size <= coff.raw_data.len() {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        coff.raw_data.as_ptr().add(data_offset),
                        base as *mut u8,
                        size,
                    );
                }
            }

            section_bases.push(base as *mut u8);
            debug!("[BOF] Section {} '{}' mapped at {:?} ({} bytes)", 
                   i, section.name_str(), base, size);
        }

        // Step 2: Resolve external symbols
        let mut symbol_addresses: HashMap<usize, usize> = HashMap::new();
        
        for (si, symbol) in coff.symbols.iter().enumerate() {
            if !symbol.is_external() || symbol.section_number > 0 {
                // Internal symbol  address is section_base + value
                if symbol.section_number > 0 {
                    let sec_idx = symbol.section_number as usize - 1;
                    if sec_idx < section_bases.len() && !section_bases[sec_idx].is_null() {
                        let addr = unsafe {
                            section_bases[sec_idx].add(symbol.value as usize) as usize
                        };
                        symbol_addresses.insert(si, addr);
                    }
                }
                continue;
            }

            let name = symbol.name_str(&coff.string_table);
            
            // Check Beacon API first
            if let Some(&addr) = self.beacon_api.get(&name) {
                symbol_addresses.insert(si, addr);
                symbols_resolved += 1;
                debug!("[BOF] Resolved Beacon API: {}  0x{:X}", name, addr);
                continue;
            }

            // Check for DLL import pattern: "library$function"
            if let Some(dollar_pos) = name.find('$') {
                let dll_name = &name[..dollar_pos];
                let func_name = &name[dollar_pos + 1..];
                
                let addr = self.resolve_dll_import(dll_name, func_name)?;
                symbol_addresses.insert(si, addr);
                symbols_resolved += 1;
                debug!("[BOF] Resolved Win32: {}!{}  0x{:X}", dll_name, func_name, addr);
                continue;
            }
            
            // Also try with __imp_ prefix stripped
            let clean_name = name.trim_start_matches("__imp_");
            if let Some(&addr) = self.beacon_api.get(clean_name) {
                symbol_addresses.insert(si, addr);
                symbols_resolved += 1;
                continue;
            }

            warn!("[BOF] Unresolved symbol: {}", name);
        }

        // Step 3: Apply relocations
        for (sec_idx, relocs) in &coff.relocations {
            let section_base = section_bases[*sec_idx];
            if section_base.is_null() { continue; }
            
            for reloc in relocs {
                let sym_addr = symbol_addresses.get(&(reloc.symbol_table_index as usize))
                    .copied()
                    .unwrap_or(0);
                
                if sym_addr == 0 { continue; }
                
                let patch_addr = unsafe { section_base.add(reloc.virtual_address as usize) };
                
                unsafe {
                    if coff.is_x64 {
                        match reloc.reloc_type {
                            IMAGE_REL_AMD64_ADDR64 => {
                                *(patch_addr as *mut u64) = sym_addr as u64;
                            }
                            IMAGE_REL_AMD64_ADDR32NB => {
                                let rva = sym_addr as i64 - (patch_addr as i64);
                                *(patch_addr as *mut i32) = rva as i32;
                            }
                            IMAGE_REL_AMD64_REL32 => {
                                let rva = sym_addr as i64 - (patch_addr as i64 + 4);
                                *(patch_addr as *mut i32) = rva as i32;
                            }
                            IMAGE_REL_AMD64_REL32_1 => {
                                let rva = sym_addr as i64 - (patch_addr as i64 + 5);
                                *(patch_addr as *mut i32) = rva as i32;
                            }
                            IMAGE_REL_AMD64_REL32_2 => {
                                let rva = sym_addr as i64 - (patch_addr as i64 + 6);
                                *(patch_addr as *mut i32) = rva as i32;
                            }
                            _ => {
                                let rt = reloc.reloc_type;
                                debug!("[BOF] Unsupported AMD64 relocation type: 0x{:04X}", rt);
                            }
                        }
                    } else {
                        match reloc.reloc_type {
                            IMAGE_REL_I386_DIR32 => {
                                *(patch_addr as *mut u32) = sym_addr as u32;
                            }
                            IMAGE_REL_I386_REL32 => {
                                let rva = sym_addr as i32 - (patch_addr as i32 + 4);
                                *(patch_addr as *mut i32) = rva;
                            }
                            _ => {
                                let rt = reloc.reloc_type;
                                debug!("[BOF] Unsupported i386 relocation type: 0x{:04X}", rt);
                            }
                        }
                    }
                }
                relocations_applied += 1;
            }
        }

        // Step 4: Execute entry point
        let entry_base = section_bases.get(entry_section)
            .copied()
            .unwrap_or(std::ptr::null_mut());
        
        if entry_base.is_null() {
            return Err("Entry section not mapped".to_string());
        }

        let entry_ptr = unsafe { entry_base.add(entry_offset as usize) };
        
        // Change entry section to executable
        let current_process = -1isize as *mut std::ffi::c_void;
        let section_size = coff.sections[entry_section].size_of_raw_data as usize;
        let _ = direct_syscall::protect_memory(
            current_process,
            entry_base as *mut std::ffi::c_void,
            section_size,
            direct_syscall::PAGE_EXECUTE_READWRITE,
        );

        info!("[BOF] Executing 'go' at {:?}", entry_ptr);

        // BOF entry point: void go(char* args, int alen)
        type BofEntryFn = unsafe extern "C" fn(*const u8, i32);
        let go: BofEntryFn = unsafe { std::mem::transmute(entry_ptr) };
        
        unsafe {
            go(args.as_ptr(), args.len() as i32);
        }

        // Step 5: Collect output
        let output = BEACON_OUTPUT_BUFFER.lock()
            .map(|buf| String::from_utf8_lossy(&buf).to_string())
            .unwrap_or_default();

        // Step 6: Free all section memory
        for base in &section_bases {
            if !base.is_null() {
                let _ = direct_syscall::free_memory(
                    current_process,
                    *base as *mut std::ffi::c_void,
                );
            }
        }

        Ok((output, (coff.sections.len(), symbols_resolved, relocations_applied)))
    }

    /// Resolve a DLL import: library$function  address
    #[cfg(target_os = "windows")]
    fn resolve_dll_import(&mut self, dll_name: &str, func_name: &str) -> Result<usize, String> {
        use std::ffi::CString;
        
        // Check cache first
        let dll_key = dll_name.to_lowercase();
        let handle = if let Some(&cached) = self.dll_cache.get(&dll_key) {
            cached as *mut std::ffi::c_void
        } else {
            // Load the DLL
            let dll_with_ext = if dll_name.contains('.') {
                dll_name.to_string()
            } else {
                format!("{}.dll", dll_name)
            };
            
            let c_dll = CString::new(dll_with_ext)
                .map_err(|_| format!("Invalid DLL name: {}", dll_name))?;
            
            unsafe {
                let handle = winapi::um::libloaderapi::GetModuleHandleA(c_dll.as_ptr());
                let handle = if handle.is_null() {
                    winapi::um::libloaderapi::LoadLibraryA(c_dll.as_ptr())
                } else {
                    handle
                };
                
                if handle.is_null() {
                    return Err(format!("Failed to load {}", dll_name));
                }
                
                self.dll_cache.insert(dll_key, handle as usize);
                handle as *mut std::ffi::c_void
            }
        };
        
        // Resolve function
        let c_func = CString::new(func_name)
            .map_err(|_| format!("Invalid function name: {}", func_name))?;
        
        unsafe {
            let addr = winapi::um::libloaderapi::GetProcAddress(
                handle as *mut _,
                c_func.as_ptr(),
            );
            
            if addr.is_null() {
                return Err(format!("Function {} not found in {}", func_name, dll_name));
            }
            
            Ok(addr as usize)
        }
    }

    /// Execute a BOF asynchronously (in background thread)
    pub fn execute_async(
        &mut self,
        object_bytes: Vec<u8>,
        bof_name: String,
        args: Vec<u8>,
    ) -> tokio::sync::oneshot::Receiver<BofExecResult> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        
        // Clone the beacon API table for the background thread
        let beacon_api = self.beacon_api.clone();
        
        std::thread::spawn(move || {
            let mut engine = BofEngine {
                beacon_api,
                dll_cache: HashMap::new(),
                exec_count: 0,
                initialized: true,
            };
            
            let result = engine.execute(&object_bytes, &bof_name, &args);
            let _ = tx.send(result);
        });
        
        rx
    }

    /// Get execution statistics
    pub fn execution_count(&self) -> u64 {
        self.exec_count
    }

    /// Status summary for Telegram
    pub fn to_telegram_status(&self) -> String {
        format!(
            " BOF Engine Status \n\
              Status: {}\n\
              Beacon API: {} functions\n\
              DLL Cache: {} libraries\n\
              Executions: {}",
            if self.initialized { " Ready" } else { " Not initialized" },
            self.beacon_api.len(),
            self.dll_cache.len(),
            self.exec_count,
        )
    }
}

// 
// GLOBAL SINGLETON
// 

use once_cell::sync::Lazy;

/// Global BOF engine instance
pub static GLOBAL_BOF_ENGINE: Lazy<Arc<RwLock<BofEngine>>> = Lazy::new(|| {
    Arc::new(RwLock::new(BofEngine::new()))
});

/// Convenience accessor
pub fn bof_engine() -> Arc<RwLock<BofEngine>> {
    GLOBAL_BOF_ENGINE.clone()
}
