//! Custom C2 Control Channel — Replaces Telegram
//!
//! Ring 1 (Operator): X-C2-Token auth → full system control
//! Ring 2 (Guests): Participant-Token → chat events + call invites only
//!
//! Architecture:
//!   Global SSE bus (tokio broadcast channel)
//!     ├── GET /api/c2/events       (Ring 1 — X-C2-Token required)
//!     ├── GET /api/chat/events     (Ring 2 — Participant-Token required)
//!     ├── POST /api/c2/cmd         (Ring 1 — execute shell commands)
//!     ├── GET /api/c2/sysinfo      (Ring 1 — system information)
//!     ├── GET /api/c2/ps           (Ring 1 — process list)
//!     ├── WS  /ws/c2/shell         (Ring 1 — interactive PTY)
//!     └── GET /api/admin/kernel-status (admin — kernel driver live status)

pub mod auth;
pub mod events;
pub mod command;
pub mod system_info;
pub mod ws_shell;
pub mod kernel_status;
