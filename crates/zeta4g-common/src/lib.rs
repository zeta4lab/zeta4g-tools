//! # zeta4g-common
//!
//! 모든 zeta4g 크레이트에서 공유하는 공통 타입과 트레이트를 정의합니다.
//!
//! ## Quick Start
//!
//! ```rust
//! use zeta4g_common::prelude::*;
//!
//! fn example() -> Result<()> {
//!     Ok(())
//! }
//! ```
//!
//! ## API Tiers
//!
//! | Tier | Access | Description |
//! |------|--------|-------------|
//! | **prelude** | `use zeta4g_common::prelude::*` | Core types for everyday use |
//! | **root** | `use zeta4g_common::*` | All commonly used types |
//! | **module** | `use zeta4g_common::config::*` | Module-specific types |
//!
//! ## Module Structure
//!
//! - [`defaults`] - Default values for all configurations
//! - [`error`] - Unified error type (`ZetaError`, `Result`)
//! - [`config`] - Common configuration types
//! - [`types`] - Common type definitions
//! - [`traits`] - Common traits
//! - [`ontology_types`] - Ontology-related types
//! - [`constraint_types`] - Database constraint types

// =============================================================================
// Module Structure
// =============================================================================

pub mod bootstrap_envelope;
pub mod config;
pub mod config_templates;
pub mod constraint_types;
pub mod defaults;
pub mod entity_ref;
pub mod error;
pub mod integrated_ingest;
pub mod ontology_types;
pub mod prelude;
pub mod runtime_profile;
pub mod secret_source;
pub mod security;
pub mod state_format;
pub mod storage_profile;
pub mod traits;
pub mod types;

// =============================================================================
// Public API - Error Handling
// =============================================================================

pub use bootstrap_envelope::{
    BOOTSTRAP_ENVELOPE_VERSION, DEFAULT_BOOTSTRAP_TTL_SECS, render_bootstrap_envelope,
};
pub use error::{ErrorCode, Result, ZetaError, codes};
pub use integrated_ingest::{
    GRAPH_EXTERNAL_ID_PROPERTY, IngestMutation, IntegratedChunk, IntegratedClaim,
    IntegratedDocument, IntegratedFulltext, IntegratedGraphEdge, IntegratedGraphNode,
    IntegratedRagCommit, IntegratedReport, IntegratedVector, stable_graph_entity_id,
};
pub use runtime_profile::{ParseRuntimeProfileError, RuntimeProfile, is_numeric_loopback};
pub use secret_source::{SecretSourceError, load_secret_file, load_secret_source};

// Default constants (re-export from defaults module for backward compatibility)
pub use defaults::{
    DEFAULT_INDEX_NAME, DEFAULT_S3_REGION, Edition, GRAPHRAG_ONTOLOGY_NAME, IndexTarget,
    IndexingMode, LlmProviderType, STAGE_DONE, STAGE_EXTRACTION, STAGE_INDEXING, STATUS_CANCELLED,
    STATUS_COMPLETED, STATUS_FAILED, STATUS_PENDING, STATUS_PROCESSING, STATUS_QUEUED,
    STATUS_RUNNING, escape_cypher_regex, escape_cypher_string, sanitize_index_to_db_name,
    validate_index_name,
};

// =============================================================================
// Public API - Ontology Types
// =============================================================================

pub use entity_ref::CanonicalEntityRef;
pub use ontology_types::{CardinalitySpec, OntologyPropertyInfo};
pub use state_format::{
    CURRENT_CONFIG_FORMAT, CURRENT_STORAGE_FORMAT, GENERATED_CONFIG_FILES, STATE_MANIFEST_FILE,
    StateFormatError, StateFormatStatus, StateManifest, prepare_data_directory,
    prepare_runtime_state, validate_data_directory,
};
pub use storage_profile::{StorageProfile, StorageProfileError, WriteSurfaceSet};

// =============================================================================
// Public API - Constraint Types
// =============================================================================

pub use config_templates::{DEFAULT_CORE_TOML, DEFAULT_SERVER_TOML};
pub use constraint_types::{CascadeAction, ReferentialAction};

// =============================================================================
// Public API - Type-safe Enums
// =============================================================================

/// LLM 프로바이더 task 식별자
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LlmTask {
    Extraction,
    ExtractionFallback,
    Reports,
    Query,
    SearchMap,
    Text2Cypher,
    Default,
}

/// [`LlmTask`] 문자열이 canonical task 이름과 일치하지 않을 때 반환되는 오류입니다.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "unsupported LLM task `{value}`; expected one of: extraction, extraction_fallback, reports, query, search_map, text2cypher, default"
)]
pub struct ParseLlmTaskError {
    value: String,
}

impl ParseLlmTaskError {
    /// 파싱이 거부된 원본 문자열을 반환합니다.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl LlmTask {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Extraction => "extraction",
            Self::ExtractionFallback => "extraction_fallback",
            Self::Reports => "reports",
            Self::Query => "query",
            Self::SearchMap => "search_map",
            Self::Text2Cypher => "text2cypher",
            Self::Default => "default",
        }
    }
}

impl std::fmt::Display for LlmTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for LlmTask {
    type Err = ParseLlmTaskError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "extraction" => Ok(Self::Extraction),
            "extraction_fallback" => Ok(Self::ExtractionFallback),
            "reports" => Ok(Self::Reports),
            "query" => Ok(Self::Query),
            "search_map" => Ok(Self::SearchMap),
            "text2cypher" => Ok(Self::Text2Cypher),
            "default" => Ok(Self::Default),
            _ => Err(ParseLlmTaskError {
                value: value.to_owned(),
            }),
        }
    }
}

// =============================================================================
// Public API - LLM Utilities
// =============================================================================

/// LLM 응답에서 `<think>...</think>` reasoning 블록을 제거합니다.
///
/// Qwen3, DeepSeek-R1 등 reasoning 모델이 content에 thinking 태그를 포함할 수 있으므로
/// JSON 파싱 전에 방어적으로 제거합니다.
pub fn strip_thinking_tags(content: &str) -> &str {
    if let Some(end_idx) = content.find("</think>") {
        &content[end_idx + "</think>".len()..]
    } else if let Some(start_idx) = content.find("<think>") {
        &content[..start_idx]
    } else {
        content
    }
}

/// LLM 응답에서 JSON 파싱 실패 시 응답 앞부분을 로깅합니다.
pub fn log_json_parse_failure(context: &str, content: &str) {
    let preview: String = content.chars().take(300).collect();
    tracing::warn!(
        context = context,
        content_len = content.len(),
        preview = %preview,
        "Failed to parse JSON from LLM response"
    );
}

// =============================================================================
// Public API - Security Utilities
// =============================================================================

pub use security::{
    GitRepoType,
    GitRepoValidationError,
    GitRepoValidationOptions,
    GitRepoValidator,
    PathValidationError,
    PathValidationOptions,
    PathValidator,
    UrlValidationError,
    UrlValidationOptions,
    UrlValidator,
    // Git 저장소 검증
    validate_git_repository,
    validate_git_repository_remote_only,
    validate_git_repository_with_allowed_hosts,
    // 경로 탐색 방지
    validate_path_for_traversal,
    validate_path_no_sensitive,
    validate_path_within_directory,
    // URL SSRF 방지
    validate_url_for_ssrf,
};

#[cfg(test)]
mod tests {
    use super::LlmTask;

    #[test]
    fn llm_task_canonical_tokens_round_trip() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let tasks = [
            LlmTask::Extraction,
            LlmTask::ExtractionFallback,
            LlmTask::Reports,
            LlmTask::Query,
            LlmTask::SearchMap,
            LlmTask::Text2Cypher,
            LlmTask::Default,
        ];

        for task in tasks {
            let token = task.as_str();
            assert_eq!(token.parse::<LlmTask>()?, task);
            assert_eq!(task.to_string(), token);
        }

        Ok(())
    }

    #[test]
    fn llm_task_rejects_non_canonical_token() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let rejected = "Extraction";
        let Err(error) = rejected.parse::<LlmTask>() else {
            return Err("non-canonical LLM task was accepted".into());
        };

        assert_eq!(error.value(), rejected);
        assert!(error.to_string().contains("extraction_fallback"));
        Ok(())
    }
}
