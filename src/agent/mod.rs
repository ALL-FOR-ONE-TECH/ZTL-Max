//! # C2 Agent Module  The Brain of ZTL
//! 
//! This module transforms ZTL from a file-transfer tool into a full Command & Control
//! agent framework. Think of it as mission control  it manages connected agents,
//! queues tasks, handles encrypted communications, and provides execution engines
//! for .NET assemblies and Beacon Object Files.
//! 
//! ## Architecture: The "Hydra" Design
//! 
//! ```text
//!     
//!                OPERATOR (Telegram Bot)            
//!     
//!                        
//!     
//!                   SESSION MANAGER                 
//!       Agent Registry  Health Check  Kill Dates  
//!     
//!                    TASK MANAGER                   
//!        Job Queue  Async Results  Task Router    
//!     
//!                 COMMS ENGINE                      
//!       HTTP/S  DNS  SMB Pipes  Raw TCP          
//!       AES-256-GCM  Malleable C2 Profiles        
//!     
//!               EXECUTION ENGINES                   
//!       .NET CLR Host  BOF Loader  Generator     
//!     
//! ```
//! 
//! ## Module Overview
//! 
//! * `session_manager` - Tracks all connected agents, their health, sleep/jitter,
//!   working hours, and kill dates. Agents organized in parent-child pivot graph.
//! 
//! * `task_manager` - Queues and dispatches 30+ task types to specific agents.
//!   Supports shell, file ops, .NET exec, BOF exec, injection, credentials, etc.
//! 
//! * `comms` - Multi-transport communication engine with per-session AES-256-GCM
//!   encryption. 4 transports (HTTP/S, DNS, SMB, TCP) + 5 malleable C2 profiles.
//! 
//! * `dotnet_engine` - Hosts the .NET CLR inside the Rust process via raw COM
//!   interop. Executes assemblies in-memory with AMSI/ETW evasion.
//! 
//! * `bof_engine` - Cobalt Strike compatible COFF/BOF loader. Parses .obj files,
//!   resolves relocations, bridges 20 Beacon API functions in Rust.
//! 
//! * `agent_generator` - Payload factory producing 9 output formats with
//!   polymorphic transforms for unique hashes every generation.

// 
// C2 AGENT CORE MODULES
// 
pub mod session_manager;
pub mod task_manager;
pub mod comms;

// 
// EXECUTION ENGINES
// 
pub mod dotnet_engine;
pub mod bof_engine;

// 
// PAYLOAD GENERATION
// 
pub mod agent_generator;

// 
// RE-EXPORTS FOR CONVENIENCE
// 

// Session Management
pub use session_manager::{
    SessionManager, AgentSession, AgentStatus, AgentMetadata,
    WorkingHours, SessionGraph,
};

// Task Management
pub use task_manager::{
    TaskManager, Task, TaskType, TaskStatus, TaskResult,
    TaskPriority,
};

// Communications
pub use comms::{
    CommsEngine, Transport, TransportType, MalleableProfile,
    C2Message, C2MessageType, CheckinData,
};

// .NET Engine
pub use dotnet_engine::{DotNetEngine, DotNetExecResult, DotNetExecConfig};

// BOF Engine
pub use bof_engine::{BofEngine, BofExecResult};

// Agent Generator
pub use agent_generator::{AgentGenerator, AgentConfig, GeneratedPayload, PayloadFormat};
