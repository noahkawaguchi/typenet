#[cfg(not(target_os = "linux"))]
compile_error!("this crate only supports Linux because it directly uses low-level Linux APIs");

pub mod application;
pub mod config;
pub mod logger;
pub mod server;

pub mod sys {
    pub mod poll;
    pub mod time;
    pub mod tun;
    pub use shutdown_signal::{ShutdownSignal, ShutdownStage};

    mod shutdown_signal;
}
