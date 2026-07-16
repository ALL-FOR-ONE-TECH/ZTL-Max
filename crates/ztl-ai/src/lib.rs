//! ZTL-AI: Embedded AI Decision Engine
//!
//! Everything lives in the binary. No external API calls. No cloud.
//! A 52-feature environment vector feeds a GBDT (<80KB, embedded via
//! `include_bytes!`) and produces 7 simultaneous decisions in <0.1ms.
//!
//! # Architecture
//! ```text
//! probe() → EnvironmentFeatures (52 fields)
//!    ↓
//! GBDTModel::predict() → AIDecision (7 outputs)
//!    ↓
//! AIController::execute() → runs best module, records outcome
//!    ↓
//! OutcomeStore::record() → learns from success/failure
//!    ↓
//! next run: GBDT scores adjusted by historical outcomes
//! ```

pub mod features;
pub mod ai;
pub mod modules;
pub mod controller;
pub mod agent;

pub use controller::{AIController, ModuleExecutor, ExecutionResult, AIError};
pub use features::vector::EnvironmentFeatures;
pub use features::apply_sim_overrides;
pub use ai::decisions::AIDecision;
pub use ai::feedback::OutcomeStore;
pub use agent::driver::{KernelDriver, DriverCapabilities, query_capabilities};
