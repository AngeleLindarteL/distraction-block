//! Distraction Block: domain logic (catalog, rules, settings), the IPC
//! protocol and client, and the `dblockd` daemon (DNS sinkhole + enforcement).
//!
//! Pure modules: [`catalog`], [`settings`], [`rules`], [`ipc`] (types).
//! Side effects live in [`enforce`] behind the [`enforce::System`] seam.

/// Timestamped log line on stderr.
#[macro_export]
macro_rules! log {
    ($($t:tt)*) => {
        eprintln!("{} {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), format!($($t)*))
    };
}

pub mod catalog;
pub mod clock;
pub mod daemon;
pub mod dns;
pub mod enforce;
pub mod ipc;
pub mod ips;
pub mod notice;
pub mod rules;
pub mod settings;
pub mod storage;
