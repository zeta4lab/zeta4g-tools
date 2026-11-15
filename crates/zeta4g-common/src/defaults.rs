//! Default values for Zeta4G configuration
//!
//! 모든 zeta4g 크레이트에서 공유하는 기본값 상수입니다.
//!
//! # 사용법
//!
//! ```rust
//! use zeta4g_common::defaults::*;
//!
//! assert_eq!(DEFAULT_HTTP_PORT, 9044);
//! ```

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

// =============================================================================
// Server Ports
// =============================================================================

/// Default HTTP port
pub const DEFAULT_HTTP_PORT: u16 = 9044;

/// Default HTTPS port
pub const DEFAULT_HTTPS_PORT: u16 = 9043;

/// Default Bolt protocol port
pub const DEFAULT_BOLT_PORT: u16 = 9045;

/// Default gRPC port (Admin, Indexing, Vector, Cluster services)
pub const DEFAULT_GRPC_PORT: u16 = 9046;

// =============================================================================
// Server Settings
// =============================================================================

/// Default bind address (localhost only)
pub const DEFAULT_HOST: &str = "127.0.0.1";

/// Default bind address (all interfaces)
pub const DEFAULT_BIND_ADDRESS: &str = "0.0.0.0";

/// Default request timeout (seconds)
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Default keep-alive timeout (seconds)
pub const DEFAULT_KEEP_ALIVE_TIMEOUT_SECS: u64 = 60;

/// Default timezone
pub const DEFAULT_TIMEZONE: &str = "utc";

/// Default maximum connections for HTTP
pub const DEFAULT_MAX_CONNECTIONS: usize = 10000;

/// Default maximum body size (16MB)
pub const DEFAULT_MAX_BODY_SIZE: usize = 16 * 1024 * 1024;

/// Default maximum encoded or decoded message size for public gRPC services (16 MiB).
pub const DEFAULT_GRPC_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// Default maximum concurrent RPCs carried by one HTTP/2 connection.
pub const DEFAULT_GRPC_CONCURRENCY_PER_CONNECTION: usize = 128;

/// Default public gRPC request timeout in seconds.
pub const DEFAULT_GRPC_TIMEOUT_SECS: u64 = 30;

/// Default maximum duration for a TLS handshake at a public listener.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 30;

/// Default maximum number of TLS handshakes processed concurrently per listener.
pub const DEFAULT_TLS_HANDSHAKE_CONCURRENCY: usize = 64;

/// Default maximum connections for Bolt
pub const DEFAULT_BOLT_MAX_CONNECTIONS: usize = 1000;

/// Default Bolt connection timeout (seconds)
pub const DEFAULT_BOLT_TIMEOUT_SECS: u64 = 30;

/// Default maximum databases
pub const DEFAULT_MAX_DATABASES: usize = 100;

/// Default metrics enabled
pub const DEFAULT_METRICS_ENABLED: bool = true;

// =============================================================================
// Query Settings
// =============================================================================

/// Default slow query threshold (milliseconds)
pub const DEFAULT_SLOW_QUERY_THRESHOLD_MS: u64 = 1000;

/// Default health check interval (seconds)
pub const DEFAULT_HEALTH_CHECK_INTERVAL_SECS: u64 = 30;

/// Default query max result size
pub const DEFAULT_MAX_RESULT_SIZE: usize = 100000;

/// Default query timeout (milliseconds)
pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 30000;

// =============================================================================
// Logging Settings
// =============================================================================

/// Default log level
pub const DEFAULT_LOG_LEVEL: &str = "info";

/// Default log format
pub const DEFAULT_LOG_FORMAT: &str = "text";

/// Default log rotation size (MB)
pub const DEFAULT_LOG_ROTATION_SIZE_MB: u64 = 100;

/// Default log rotation file count
pub const DEFAULT_LOG_ROTATION_COUNT: u32 = 7;

// =============================================================================
// TLS Settings
// =============================================================================

/// Default minimum TLS version
pub const DEFAULT_TLS_MIN_VERSION: &str = "1.2";

// =============================================================================
// Auth Settings
// =============================================================================

/// Default authentication method
pub const DEFAULT_AUTH_METHOD: &str = "basic";

/// Default access token TTL (seconds) - 1 hour
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3600;

/// Default refresh token TTL (seconds) - 7 days
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 604800;

// =============================================================================
// CORS Settings
// =============================================================================

/// Default CORS max age (seconds)
pub const DEFAULT_CORS_MAX_AGE_SECS: u64 = 3600;

// =============================================================================
// Connection Pool Settings
// =============================================================================

/// Default pool minimum size
pub const DEFAULT_POOL_MIN_SIZE: usize = 1;

/// Default pool maximum size
pub const DEFAULT_POOL_MAX_SIZE: usize = 10;

/// Default idle timeout (seconds)
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;

/// Default acquire timeout (seconds)
pub const DEFAULT_ACQUIRE_TIMEOUT_SECS: u64 = 30;

/// Default connection max lifetime (seconds)
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 3600;

// =============================================================================
// Embedding Provider Settings
// =============================================================================

/// Default embedding provider
pub const DEFAULT_EMBEDDING_PROVIDER: &str = "ollama";

/// Default max concurrent requests
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 10;

/// Default fallback delay (milliseconds)
pub const DEFAULT_FALLBACK_DELAY_MS: u64 = 100;

/// Default embedding batch timeout (milliseconds)
pub const DEFAULT_EMBEDDING_BATCH_TIMEOUT_MS: u64 = 5000;

// =============================================================================
// Index Settings
// =============================================================================

/// Default index namespace name (used for graphs/{name}, vectors/{name}, fulltext/{name})
pub const DEFAULT_INDEX_NAME: &str = "zeta4g";

/// 인덱스 이름을 유효한 DB 이름으로 변환
///
/// - 하이픈(`-`) → 언더스코어(`_`)
/// - TenantDatabaseManager::is_valid_name() 규칙: `[a-zA-Z][a-zA-Z0-9_]*`, 최대 63자
pub fn sanitize_index_to_db_name(index_name: &str) -> Option<String> {
    let sanitized = index_name.replace('-', "_");
    if sanitized.is_empty() || sanitized.len() > 63 {
        return None;
    }
    let first = sanitized.chars().next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !sanitized
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(sanitized)
}

/// 인덱스 이름 유효성 검증 (하이픈 허용)
///
/// Vector/Fulltext 인덱스용. 하이픈(`-`)을 허용하며, path traversal만 방지.
/// - 허용 패턴: `[a-zA-Z][a-zA-Z0-9_-]*`, 최대 63자
/// - Graph DB 이름에는 `sanitize_index_to_db_name()`을 사용할 것
pub fn validate_index_name(index_name: &str) -> Option<&str> {
    if index_name.is_empty() || index_name.len() > 63 {
        return None;
    }
    let first = index_name.chars().next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !index_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(index_name)
}

/// 인덱싱/검색 시 각 저장소의 대상 네임스페이스
///
/// 세 저장소(vector, fulltext, graph)를 개별 또는 통합으로 지정할 수 있습니다.
///
/// # 결정 로직 (우선순위: 개별 > 통합 > 기본값)
/// ```text
/// vector_index   = --vector-index   || --index || "zeta4g"
/// fulltext_index = --fulltext-index || --index || "zeta4g"
/// database       = --database       || --index || "zeta4g"
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IndexTarget {
    /// 벡터 인덱스 네임스페이스
    pub vector_index: String,
    /// 풀텍스트 인덱스 네임스페이스
    pub fulltext_index: String,
    /// 그래프 DB 이름
    pub database: String,
}

impl Default for IndexTarget {
    fn default() -> Self {
        Self {
            vector_index: DEFAULT_INDEX_NAME.to_string(),
            fulltext_index: DEFAULT_INDEX_NAME.to_string(),
            database: DEFAULT_INDEX_NAME.to_string(),
        }
    }
}

impl IndexTarget {
    /// 통합 인덱스 이름으로 생성 (vector/fulltext/graph 모두 동일)
    pub fn unified(index_name: &str) -> Self {
        Self {
            vector_index: index_name.to_string(),
            fulltext_index: index_name.to_string(),
            database: index_name.to_string(),
        }
    }

    /// 통합 인덱스 + 개별 오버라이드로 생성
    ///
    /// 각 개별 값이 Some이면 오버라이드, None이면 base 사용
    pub fn resolve(
        base: Option<&str>,
        vector_index: Option<&str>,
        fulltext_index: Option<&str>,
        database: Option<&str>,
    ) -> Self {
        let base = base.unwrap_or(DEFAULT_INDEX_NAME);
        Self {
            vector_index: vector_index.unwrap_or(base).to_string(),
            fulltext_index: fulltext_index.unwrap_or(base).to_string(),
            database: database.unwrap_or(base).to_string(),
        }
    }

    /// 기본값인지 확인
    pub fn is_default(&self) -> bool {
        self.vector_index == DEFAULT_INDEX_NAME
            && self.fulltext_index == DEFAULT_INDEX_NAME
            && self.database == DEFAULT_INDEX_NAME
    }

    /// DB 이름을 sanitize (하이픈→언더스코어)
    pub fn sanitized_database(&self) -> Option<String> {
        sanitize_index_to_db_name(&self.database)
    }
}

// =============================================================================
// LM Studio Defaults
// =============================================================================

/// Default LM Studio base URL
pub const DEFAULT_LMSTUDIO_BASE_URL: &str = "http://localhost:1234/v1";

/// Default LM Studio LLM model
pub const DEFAULT_LMSTUDIO_LLM_MODEL: &str = "ministral-3-14b-reasoning-2512";

/// Default LM Studio embedding model
pub const DEFAULT_LMSTUDIO_EMBEDDING_MODEL: &str = "text-embedding-bge-reranker-v2-m3";

/// Default LM Studio embedding dimensions
pub const DEFAULT_LMSTUDIO_EMBEDDING_DIMENSIONS: usize = 1024;

/// Default LM Studio timeout (seconds)
pub const DEFAULT_LMSTUDIO_TIMEOUT_SECS: u64 = 120;

// =============================================================================
// OpenAI Defaults
// =============================================================================

/// Default OpenAI model
pub const DEFAULT_OPENAI_MODEL: &str = "gpt-4-turbo";

/// Default OpenAI base URL
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";

/// Default OpenAI embedding model
pub const DEFAULT_OPENAI_EMBEDDING_MODEL: &str = "text-embedding-3-small";

/// Default OpenAI embedding dimensions
pub const DEFAULT_OPENAI_EMBEDDING_DIMENSIONS: usize = 1536;

// =============================================================================
// Anthropic Defaults
// =============================================================================

/// Default Anthropic model
pub const DEFAULT_ANTHROPIC_MODEL: &str = "claude-3-5-sonnet-latest";

/// Default Anthropic base URL
pub const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com/v1";

// =============================================================================
// Google/Gemini Defaults
// =============================================================================

/// Default Gemini model
pub const DEFAULT_GEMINI_MODEL: &str = "gemini-1.5-pro";

/// Default Gemini base URL
pub const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta";

/// Default Google embedding model
pub const DEFAULT_GOOGLE_EMBEDDING_MODEL: &str = "gemini-embedding-001";

/// Default Google embedding dimensions
pub const DEFAULT_GOOGLE_EMBEDDING_DIMENSIONS: usize = 3072;

// =============================================================================
// Ollama Defaults
// =============================================================================

/// Default Ollama base URL
pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://localhost:11434";

/// Default Ollama model
pub const DEFAULT_OLLAMA_MODEL: &str = "llama3:8b";

/// Default Ollama embedding model
pub const DEFAULT_OLLAMA_EMBEDDING_MODEL: &str = "nomic-embed-text";

/// Default Ollama embedding dimensions
pub const DEFAULT_OLLAMA_EMBEDDING_DIMENSIONS: usize = 768;

/// Default Ollama timeout (seconds)
pub const DEFAULT_OLLAMA_TIMEOUT_SECS: u64 = 120;

// =============================================================================
// Other LLM Provider Defaults
// =============================================================================

/// Default vLLM base URL
pub const DEFAULT_VLLM_BASE_URL: &str = "http://localhost:8000";

/// Default llama.cpp base URL
pub const DEFAULT_LLAMACPP_BASE_URL: &str = "http://localhost:8080";

/// Default Cohere embedding model
pub const DEFAULT_COHERE_EMBEDDING_MODEL: &str = "embed-english-v3.0";

/// Default Cohere embedding dimensions
pub const DEFAULT_COHERE_EMBEDDING_DIMENSIONS: usize = 1024;

// =============================================================================
// Cache Settings
// =============================================================================

/// Default embedding cache max size
pub const DEFAULT_EMBEDDING_CACHE_MAX_SIZE: usize = 10000;

/// Default cache TTL (seconds)
pub const DEFAULT_CACHE_TTL_SECS: u64 = 3600;

/// Default LLM cache max size
pub const DEFAULT_LLM_CACHE_MAX_SIZE: usize = 1000;

/// Default token cache capacity
pub const DEFAULT_TOKEN_CACHE_CAPACITY: usize = 10000;

// =============================================================================
// Batch Settings
// =============================================================================

/// Default batch max size
pub const DEFAULT_BATCH_MAX_SIZE: usize = 100;

/// Default batch timeout (milliseconds)
pub const DEFAULT_BATCH_TIMEOUT_MS: u64 = 30000;

// =============================================================================
// Retry Settings
// =============================================================================

/// Default retry max attempts
pub const DEFAULT_RETRY_MAX_ATTEMPTS: usize = 3;

/// Default retry initial delay (milliseconds)
pub const DEFAULT_RETRY_INITIAL_DELAY_MS: u64 = 1000;

/// Default retry max delay (milliseconds)
pub const DEFAULT_RETRY_MAX_DELAY_MS: u64 = 10000;

// =============================================================================
// Token Counting
// =============================================================================

/// Default CJK token weight (한글/중국어/일본어)
pub const DEFAULT_CJK_TOKEN_WEIGHT: f32 = 2.5;

/// Default code token weight
pub const DEFAULT_CODE_TOKEN_WEIGHT: f32 = 1.2;

// =============================================================================
// Circuit Breaker Settings
// =============================================================================

/// Default circuit breaker failure threshold
pub const DEFAULT_CB_FAILURE_THRESHOLD: usize = 5;

/// Default circuit breaker failure window (seconds)
pub const DEFAULT_CB_FAILURE_WINDOW_SECS: u64 = 60;

/// Default circuit breaker half-open timeout (seconds)
pub const DEFAULT_CB_HALF_OPEN_TIMEOUT_SECS: u64 = 30;

/// Default circuit breaker success threshold
pub const DEFAULT_CB_SUCCESS_THRESHOLD: usize = 3;

// =============================================================================
// NER (Named Entity Recognition) Settings
// =============================================================================

/// Default NER minimum confidence
pub const DEFAULT_NER_MIN_CONFIDENCE: f32 = 0.5;

/// Default NER allow nested entities
pub const DEFAULT_NER_ALLOW_NESTED: bool = false;

/// Default NER language
pub const DEFAULT_NER_LANGUAGE: &str = "ko";

/// Default NER timeout (milliseconds)
pub const DEFAULT_NER_TIMEOUT_MS: u64 = 30000;

/// Default NER LLM max tokens
pub const DEFAULT_NER_LLM_MAX_TOKENS: usize = 1024;

/// Default NER LLM temperature
pub const DEFAULT_NER_LLM_TEMPERATURE: f32 = 0.0;

// =============================================================================
// Relation Extraction Settings
// =============================================================================

/// Default relation minimum confidence
pub const DEFAULT_RELATION_MIN_CONFIDENCE: f32 = 0.5;

/// Default relation allow self-referential
pub const DEFAULT_RELATION_ALLOW_SELF: bool = false;

/// Default relation timeout (milliseconds)
pub const DEFAULT_RELATION_TIMEOUT_MS: u64 = 30000;

/// Default relation LLM max tokens
pub const DEFAULT_RELATION_LLM_MAX_TOKENS: usize = 1024;

/// Default relation LLM temperature
pub const DEFAULT_RELATION_LLM_TEMPERATURE: f32 = 0.0;

// =============================================================================
// Vector Index (HNSW) Settings
// =============================================================================

/// Default vector dimensions (OpenAI text-embedding-3-small)
pub const DEFAULT_VECTOR_DIMENSIONS: usize = 1536;

/// Default vector distance function
pub const DEFAULT_VECTOR_DISTANCE: &str = "cosine";

/// Default HNSW M parameter (max neighbors per node)
pub const DEFAULT_HNSW_M: usize = 16;

/// Default HNSW M_MAX0 parameter (max neighbors at layer 0)
pub const DEFAULT_HNSW_M_MAX0: usize = 32;

/// Default HNSW ef_construction parameter
pub const DEFAULT_HNSW_EF_CONSTRUCTION: usize = 200;

/// Default HNSW ef_search parameter
pub const DEFAULT_HNSW_EF_SEARCH: usize = 50;

/// Default vector page offset
pub const DEFAULT_VECTOR_PAGE_OFFSET: usize = 10000;

// =============================================================================
// Vector Search Settings
// =============================================================================

/// Default vector search limit
pub const DEFAULT_VECTOR_SEARCH_LIMIT: usize = 10;

/// Default vector search max limit
pub const DEFAULT_VECTOR_SEARCH_MAX_LIMIT: usize = 1000;

/// Default vector search timeout (milliseconds)
pub const DEFAULT_VECTOR_SEARCH_TIMEOUT_MS: u64 = 5000;

/// Default vector inline threshold (dimensions)
pub const DEFAULT_VECTOR_INLINE_THRESHOLD: usize = 64;

/// Default vector cache size
pub const DEFAULT_VECTOR_CACHE_SIZE: usize = 10000;

// =============================================================================
// LLM Generation Settings
// =============================================================================

/// Default LLM temperature
pub const DEFAULT_LLM_TEMPERATURE: f32 = 0.7;

/// Default LLM max tokens
pub const DEFAULT_LLM_MAX_TOKENS: usize = 8192;

/// Default LLM request timeout (seconds)
pub const DEFAULT_LLM_TIMEOUT_SECS: u64 = 60;

// =============================================================================
// Cypher Safety Utilities
// =============================================================================

// =============================================================================
// Edition
// =============================================================================

/// Zeta4G 에디션
///
/// ```text
/// Base → HA → GX
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Edition {
    /// 그래프 DB 서버 + 온톨로지 + Vector/Fulltext
    #[default]
    Base,
    /// Base + HA 클러스터 + 분산 그래프
    HA,
    /// HA + 분산 Vector/Fulltext + 분산 컴퓨팅 (Pregel/BSP)
    GX,
}

impl Edition {
    /// 에디션 이름 (대문자, 표시용)
    pub fn name(&self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::HA => "HA",
            Self::GX => "GX",
        }
    }

    /// 소문자 식별자
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::HA => "ha",
            Self::GX => "gx",
        }
    }

    /// 에디션 설명
    pub fn description(&self) -> &'static str {
        match self {
            Self::Base => "Graph Database Server with Vector and Fulltext",
            Self::HA => "High Availability Database",
            Self::GX => "Advanced Analytics Platform",
        }
    }

    /// 로그 파일 이름
    pub fn log_file_name(&self) -> &'static str {
        match self {
            Self::Base => "zeta4g.log",
            Self::HA => "zeta4g-ha.log",
            Self::GX => "zeta4g-gx.log",
        }
    }

    /// 환경변수(`ZETA4G_EDITION`)에서 에디션 결정
    pub fn from_env() -> Self {
        std::env::var("ZETA4G_EDITION")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_default()
    }

    /// Ontology 기능 포함 여부
    pub fn has_ontology(&self) -> bool {
        true
    }

    /// RAG 기능 포함 여부
    pub fn has_rag(&self) -> bool {
        false
    }

    /// HA 클러스터 기능 포함 여부
    pub fn has_ha(&self) -> bool {
        matches!(self, Self::HA | Self::GX)
    }

    /// Vector 검색 기능 포함 여부
    pub fn has_vector(&self) -> bool {
        true
    }

    /// 분산 Vector 기능 포함 여부
    pub fn has_distributed_vector(&self) -> bool {
        matches!(self, Self::GX)
    }

    /// 분산 컴퓨팅 기능 포함 여부
    pub fn has_computing(&self) -> bool {
        matches!(self, Self::GX)
    }
}

impl fmt::Display for Edition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Edition {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "base" => Ok(Self::Base),
            "ha" => Ok(Self::HA),
            "gx" => Ok(Self::GX),
            _ => Err(format!("Unknown edition: '{}'. Valid: base, ha, gx", s)),
        }
    }
}

// =============================================================================
// Job/Progress Status
// =============================================================================

/// Job 상태: 대기 중 (JobStatus::Pending과 일치)
pub const STATUS_PENDING: &str = "pending";
/// Job 상태: 큐에 대기 중 (Computing 전용)
pub const STATUS_QUEUED: &str = "queued";
/// Job 상태: 처리 중
pub const STATUS_PROCESSING: &str = "processing";
/// Job 상태: 실행 중
pub const STATUS_RUNNING: &str = "running";
/// Job 상태: 완료
pub const STATUS_COMPLETED: &str = "completed";
/// Job 상태: 실패
pub const STATUS_FAILED: &str = "failed";
/// Job 상태: 취소됨
pub const STATUS_CANCELLED: &str = "cancelled";

/// Progress 단계: 완료
pub const STAGE_DONE: &str = "done";
/// Progress 단계: 추출
pub const STAGE_EXTRACTION: &str = "extraction";
/// Progress 단계: 인덱싱
pub const STAGE_INDEXING: &str = "indexing";

// =============================================================================
// S3 Defaults
// =============================================================================

/// 기본 AWS 리전
pub const DEFAULT_S3_REGION: &str = "us-east-1";

// =============================================================================
// LLM Provider Type
// =============================================================================

/// LLM/Embedding 프로바이더 타입
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LlmProviderType {
    OpenAI,
    Anthropic,
    Gemini,
    Ollama,
    Qwen,
    Cohere,
    LMStudio,
    #[serde(rename = "vllm")]
    VLLM,
    #[serde(rename = "llamacpp")]
    LlamaCpp,
    Cloudflare,
    /// Built-in BGE-M3 등
    Builtin,
    /// OpenAI 호환 서버
    #[serde(rename = "openai_compatible")]
    OpenAICompatible,
}

impl LlmProviderType {
    /// 문자열 식별자
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OpenAI => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
            Self::Qwen => "qwen",
            Self::Cohere => "cohere",
            Self::LMStudio => "lmstudio",
            Self::VLLM => "vllm",
            Self::LlamaCpp => "llamacpp",
            Self::Cloudflare => "cloudflare",
            Self::Builtin => "builtin",
            Self::OpenAICompatible => "openai_compatible",
        }
    }

    /// API 키 환경변수 이름 (로컬 프로바이더는 None)
    pub fn api_key_env_var(&self) -> Option<&'static str> {
        match self {
            Self::OpenAI => Some("OPENAI_API_KEY"),
            Self::Anthropic => Some("ANTHROPIC_API_KEY"),
            Self::Gemini => Some("GOOGLE_AI_API_KEY"),
            Self::Qwen => Some("DASHSCOPE_API_KEY"),
            Self::Cohere => Some("COHERE_API_KEY"),
            Self::Cloudflare => Some("CLOUDFLARE_API_TOKEN"),
            Self::Ollama
            | Self::LMStudio
            | Self::VLLM
            | Self::LlamaCpp
            | Self::Builtin
            | Self::OpenAICompatible => None,
        }
    }

    /// 환경변수에서 API 키 읽기 (로컬 프로바이더는 빈 문자열)
    pub fn resolve_api_key(&self) -> Option<String> {
        match self.api_key_env_var() {
            Some(var) => std::env::var(var).ok(),
            None => Some(String::new()),
        }
    }

    /// API 키가 필요한지 여부
    pub fn needs_api_key(&self) -> bool {
        self.api_key_env_var().is_some()
    }

    /// 기본 base URL
    pub fn default_base_url(&self) -> Option<&'static str> {
        match self {
            Self::OpenAI => Some(DEFAULT_OPENAI_BASE_URL),
            Self::Anthropic => Some(DEFAULT_ANTHROPIC_BASE_URL),
            Self::Gemini => Some(DEFAULT_GEMINI_BASE_URL),
            Self::Ollama => Some(DEFAULT_OLLAMA_BASE_URL),
            Self::LMStudio => Some(DEFAULT_LMSTUDIO_BASE_URL),
            Self::VLLM => Some(DEFAULT_VLLM_BASE_URL),
            Self::LlamaCpp => Some(DEFAULT_LLAMACPP_BASE_URL),
            _ => None,
        }
    }

    /// LLMProviderFactory에 전달할 프로바이더 타입 문자열
    ///
    /// openai_compatible, lmstudio → "openai"로 매핑
    pub fn factory_type(&self) -> &'static str {
        match self {
            Self::OpenAICompatible | Self::LMStudio => "openai",
            other => other.as_str(),
        }
    }
}

impl fmt::Display for LlmProviderType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LlmProviderType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "openai" => Ok(Self::OpenAI),
            "anthropic" | "claude" => Ok(Self::Anthropic),
            "gemini" | "google" => Ok(Self::Gemini),
            "ollama" => Ok(Self::Ollama),
            "qwen" | "dashscope" => Ok(Self::Qwen),
            "cohere" => Ok(Self::Cohere),
            "lmstudio" | "lm_studio" => Ok(Self::LMStudio),
            "vllm" => Ok(Self::VLLM),
            "llamacpp" | "llama_cpp" | "llama.cpp" => Ok(Self::LlamaCpp),
            "cloudflare" => Ok(Self::Cloudflare),
            "builtin" | "bge-m3" | "bgem3" => Ok(Self::Builtin),
            "openai_compatible" => Ok(Self::OpenAICompatible),
            _ => Err(format!(
                "Unknown LLM provider: '{}'. Valid: openai, anthropic, gemini, ollama, qwen, cohere, lmstudio, vllm, llamacpp, cloudflare, builtin",
                s
            )),
        }
    }
}

// =============================================================================
// Indexing Mode
// =============================================================================

/// 인덱싱 모드 프리셋
///
/// - `Graphrag`: Graph + Vector + Fulltext + NER + Relation (GraphRAG)
/// - `Domain`: 도메인 온톨로지 기반 구조화 추출
/// - `Simple`: Vector + Fulltext만 (LLM 불필요)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexingMode {
    /// Vector + Fulltext만 (LLM 불필요)
    Simple,
    /// Graph + Vector + Fulltext + NER + Relation (GraphRAG)
    #[default]
    Graphrag,
    /// 도메인 온톨로지 기반 구조화 추출 (온톨로지 필수)
    Domain,
}

impl IndexingMode {
    /// GraphRag/Domain 모드에서 entity/relation 추출이 필요한지
    pub fn needs_extraction(&self) -> bool {
        matches!(self, Self::Graphrag | Self::Domain)
    }

    /// GraphRag 모드에서만 커뮤니티 탐지가 필요한지
    pub fn needs_community(&self) -> bool {
        matches!(self, Self::Graphrag)
    }

    /// 문자열 표현 반환
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Graphrag => "graphrag",
            Self::Domain => "domain",
        }
    }
}

impl fmt::Display for IndexingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IndexingMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "graphrag" => Ok(Self::Graphrag),
            "domain" => Ok(Self::Domain),
            "simple" => Ok(Self::Simple),
            _ => Err(format!(
                "Unknown indexing mode: '{}'. Valid: graphrag, domain, simple",
                s
            )),
        }
    }
}

// =============================================================================
// GraphRAG Ontology Name
// =============================================================================

/// GraphRAG 온톨로지 이름 (서버 시작 시 자동 생성되는 기본 온톨로지)
pub const GRAPHRAG_ONTOLOGY_NAME: &str = "graphrag";

// =============================================================================
// Cypher Utilities
// =============================================================================

/// Cypher 문자열 리터럴에 삽입할 값을 이스케이프
///
/// single quote, double quote, backslash, newline 등을 이스케이프하여
/// Cypher 인젝션을 방지합니다.
pub fn escape_cypher_string(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\'' => escaped.push_str("\\'"),
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            _ => escaped.push(c),
        }
    }
    escaped
}

/// Cypher 정규식(`=~`) 연산자에 삽입할 값을 이스케이프
///
/// regex 메타문자를 이스케이프하여 ReDoS 및 패턴 인젝션을 방지합니다.
pub fn escape_cypher_regex(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '\\' => {
                escaped.push('\\');
                escaped.push(c);
            }
            _ => escaped.push(c),
        }
    }
    escaped
}
