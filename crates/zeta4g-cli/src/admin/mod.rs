//! Zeta4G Admin Tool Common Module
//!
//! 모든 에디션에서 공유하는 관리 도구 로직 (gRPC 기반)
//!
//! # 사용법
//!
//! ```rust,ignore
//! fn main() -> std::process::ExitCode {
//!     zeta4g_cli::admin::run()
//! }
//! ```
//!
//! ## gRPC 서버 주소 설정
//!
//! CLI 인수 또는 환경변수로 gRPC 서버 주소를 설정할 수 있습니다:
//!
//! ```bash
//! # CLI 인수
//! z4g admin --address 127.0.0.1:9046 status
//!
//! # 환경변수
//! ZETA4G_GRPC_ADDRESS=127.0.0.1:9046 z4g admin status
//! ```

pub mod cli;
pub mod dispatcher;

use std::process::ExitCode;

pub use cli::{Args, Command, IoFormat};

/// Admin 도구 실행
pub fn execute(args: Args) -> ExitCode {
    args.command.execute(&args)
}
