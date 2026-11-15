//! Zeta4G Ontology CLI Common Module
//!
//! 모든 에디션에서 공유하는 온톨로지 관리 도구 로직 (gRPC 기반)
//!
//! # 사용법
//!
//! ```rust,ignore
//! fn main() -> std::process::ExitCode {
//!     zeta4g_cli::onto::run()
//! }
//! ```
//!
//! ## 명령
//!
//! ### 온톨로지 관리
//! - `status`: 온톨로지 시스템 상태
//! - `list`: 온톨로지 목록 조회
//! - `create <id>`: 온톨로지 생성
//! - `get <id>`: 온톨로지 조회
//! - `delete <id>`: 온톨로지 삭제
//!
//! ### 스키마 조회
//! - `schema <id>`: LLM용 스키마 조회 (--format: prompt/json/cypher)
//! - `schema2cypher <id>`: 스키마 → Cypher 변환
//!
//! ### 검증/추론
//! - `validate <id>`: 데이터 검증 (--file)
//! - `validate-cypher <id>`: Cypher 검증
//! - `resolve <id>`: 별칭 해석 (--terms)
//! - `infer <id>`: 추론 실행
//!
//! ### Import/Export
//! - `import <file>`: RDF/OWL 가져오기
//! - `export <id>`: RDF/OWL 내보내기
//!
//! ### 변환
//! - `graph2cypher <file>`: 그래프 → Cypher
//! - `cypher2graph <file>`: Cypher → 그래프
//!
//! ### Diff/Merge
//! - `diff <base> <other>`: 온톨로지 비교
//! - `merge <base> <other>`: 온톨로지 병합
//!
//! ### Schema Evolution
//! - `evolve split-labels`: 라벨 분할
//! - `evolve merge-labels`: 라벨 병합
//! - `evolve split-relations`: 관계 분할
//! - `evolve add-property`: 프로퍼티 추가
//! - `evolve preview`: 드라이런

pub mod cli;
pub mod dispatcher;
mod helpers;

use std::process::ExitCode;

pub use cli::{Args, Command, EvolveAction};

/// Ontology 도구 실행
pub fn execute(args: Args) -> ExitCode {
    args.command.execute(&args)
}
