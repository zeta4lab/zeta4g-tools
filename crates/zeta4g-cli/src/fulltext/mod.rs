//! Zeta4G Fulltext CLI Common Module
//!
//! 모든 에디션에서 공유하는 전문 검색 CLI 로직 (gRPC 기반)
//!
//! # 사용법
//!
//! ```rust,ignore
//! fn main() -> std::process::ExitCode {
//!     zeta4g_cli::fulltext::run()
//! }
//! ```

pub mod cli;
pub mod dispatcher;

use std::process::ExitCode;

pub use cli::Args;

/// Fulltext CLI 실행
pub fn execute(args: Args) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create tokio runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(dispatcher::execute(args))
}
