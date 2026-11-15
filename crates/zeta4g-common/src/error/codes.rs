//! 에러 코드 상수 정의
//!
//! 모든 에러는 구조화된 코드를 가지며, 이를 통해 에러를 분류하고 추적할 수 있습니다.
//!
//! # 코드 형식
//!
//! `{DOMAIN}-{CATEGORY}-{CODE}`
//!
//! - DOMAIN: 2자리 도메인 코드 (GR, TX, CY, ON, VE, RA, CL 등)
//! - CATEGORY: 카테고리 이름 (NODE, LOCK, SYNTAX 등)
//! - CODE: 3자리 숫자 코드
//!
//! # 도메인 목록
//!
//! | 도메인 | 설명 |
//! |--------|------|
//! | GR | Graph Engine |
//! | TX | Transaction |
//! | CY | Cypher |
//! | ON | Ontology |
//! | FT | Fulltext |
//! | VE | Vector |
//! | EM | Embedding |
//! | RA | RAG |
//! | CL | Cluster |
//! | SV | Server |

use std::fmt;

/// 구조화된 에러 코드
///
/// 에러를 도메인/카테고리/코드로 분류합니다.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ErrorCode {
    /// 도메인 코드 (2자리: GR, TX, CY 등)
    pub domain: &'static str,
    /// 카테고리 (NODE, LOCK, SYNTAX 등)
    pub category: &'static str,
    /// 숫자 코드
    pub code: u16,
}

impl ErrorCode {
    /// 새 에러 코드 생성
    pub const fn new(domain: &'static str, category: &'static str, code: u16) -> Self {
        Self {
            domain,
            category,
            code,
        }
    }

    /// 전체 코드 문자열 반환 (예: "GR-NODE-001")
    pub fn full_code(&self) -> String {
        format!("{}-{}-{:03}", self.domain, self.category, self.code)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}-{:03}", self.domain, self.category, self.code)
    }
}

// =============================================================================
// Graph Engine Errors (GR)
// =============================================================================

/// 그래프 엔진 에러 코드
pub mod graph {
    use super::ErrorCode;

    // Node 관련
    pub const NODE_NOT_FOUND: ErrorCode = ErrorCode::new("GR", "NODE", 1);
    pub const NODE_CREATE_FAILED: ErrorCode = ErrorCode::new("GR", "NODE", 2);
    pub const NODE_UPDATE_FAILED: ErrorCode = ErrorCode::new("GR", "NODE", 3);
    pub const NODE_DELETE_FAILED: ErrorCode = ErrorCode::new("GR", "NODE", 4);

    // Edge 관련
    pub const EDGE_NOT_FOUND: ErrorCode = ErrorCode::new("GR", "EDGE", 1);
    pub const EDGE_CREATE_FAILED: ErrorCode = ErrorCode::new("GR", "EDGE", 2);
    pub const EDGE_UPDATE_FAILED: ErrorCode = ErrorCode::new("GR", "EDGE", 3);
    pub const EDGE_DELETE_FAILED: ErrorCode = ErrorCode::new("GR", "EDGE", 4);

    // Property 관련
    pub const PROPERTY_NOT_FOUND: ErrorCode = ErrorCode::new("GR", "PROP", 1);
    pub const PROPERTY_TYPE_MISMATCH: ErrorCode = ErrorCode::new("GR", "PROP", 2);
    pub const PROPERTY_INVALID: ErrorCode = ErrorCode::new("GR", "PROP", 3);

    // Label 관련
    pub const LABEL_NOT_FOUND: ErrorCode = ErrorCode::new("GR", "LABEL", 1);
    pub const LABEL_INVALID: ErrorCode = ErrorCode::new("GR", "LABEL", 2);

    // Index 관련
    pub const INDEX_NOT_FOUND: ErrorCode = ErrorCode::new("GR", "INDEX", 1);
    pub const INDEX_CREATE_FAILED: ErrorCode = ErrorCode::new("GR", "INDEX", 2);
    pub const INDEX_CORRUPTED: ErrorCode = ErrorCode::new("GR", "INDEX", 3);

    // Constraint 관련
    pub const CONSTRAINT_VIOLATION: ErrorCode = ErrorCode::new("GR", "CONST", 1);
    pub const CONSTRAINT_NOT_FOUND: ErrorCode = ErrorCode::new("GR", "CONST", 2);

    // Storage 관련
    pub const STORAGE_IO: ErrorCode = ErrorCode::new("GR", "STOR", 1);
    pub const STORAGE_CORRUPTION: ErrorCode = ErrorCode::new("GR", "STOR", 2);
    pub const STORAGE_CAPACITY: ErrorCode = ErrorCode::new("GR", "STOR", 3);

    // Database-scoped memory admission
    pub const MEMORY_ADMISSION_DENIED: ErrorCode = ErrorCode::new("GR", "MEM", 1);

    // Serialization 관련
    pub const SERIALIZATION_FAILED: ErrorCode = ErrorCode::new("GR", "SER", 1);
    pub const DESERIALIZATION_FAILED: ErrorCode = ErrorCode::new("GR", "SER", 2);

    // System 관련
    pub const BUFFER_POOL_EXHAUSTED: ErrorCode = ErrorCode::new("GR", "SYS", 1);
    pub const NOT_IMPLEMENTED: ErrorCode = ErrorCode::new("GR", "SYS", 2);
    pub const SYSTEM_ERROR: ErrorCode = ErrorCode::new("GR", "SYS", 99);
}

// =============================================================================
// Transaction Errors (TX)
// =============================================================================

/// 트랜잭션 에러 코드
pub mod transaction {
    use super::ErrorCode;

    // 상태 관련
    pub const TX_NOT_FOUND: ErrorCode = ErrorCode::new("TX", "STATE", 1);
    pub const TX_ALREADY_COMMITTED: ErrorCode = ErrorCode::new("TX", "STATE", 2);
    pub const TX_ALREADY_ABORTED: ErrorCode = ErrorCode::new("TX", "STATE", 3);
    pub const TX_INVALID_STATE: ErrorCode = ErrorCode::new("TX", "STATE", 4);

    // Lock 관련
    pub const LOCK_FAILED: ErrorCode = ErrorCode::new("TX", "LOCK", 1);
    pub const LOCK_TIMEOUT: ErrorCode = ErrorCode::new("TX", "LOCK", 2);
    pub const LOCK_UPGRADE_FAILED: ErrorCode = ErrorCode::new("TX", "LOCK", 3);
    pub const LOCK_POISONED: ErrorCode = ErrorCode::new("TX", "LOCK", 4);
    pub const DEADLOCK: ErrorCode = ErrorCode::new("TX", "LOCK", 5);

    // WAL 관련
    pub const WAL_CORRUPTED: ErrorCode = ErrorCode::new("TX", "WAL", 1);
    pub const WAL_WRITE_FAILED: ErrorCode = ErrorCode::new("TX", "WAL", 2);
    pub const WAL_SYNC_FAILED: ErrorCode = ErrorCode::new("TX", "WAL", 3);

    // MVCC 관련
    pub const WRITE_CONFLICT: ErrorCode = ErrorCode::new("TX", "MVCC", 1);
    pub const VERSION_NOT_FOUND: ErrorCode = ErrorCode::new("TX", "MVCC", 2);
    pub const MVCC_CONFLICT: ErrorCode = ErrorCode::new("TX", "MVCC", 3);
}

// =============================================================================
// Cypher Errors (CY)
// =============================================================================

/// Cypher 에러 코드
pub mod cypher {
    use super::ErrorCode;

    // Parse 관련
    pub const SYNTAX_ERROR: ErrorCode = ErrorCode::new("CY", "PARSE", 1);
    pub const SEMANTIC_ERROR: ErrorCode = ErrorCode::new("CY", "PARSE", 2);
    pub const INVALID_QUERY: ErrorCode = ErrorCode::new("CY", "PARSE", 3);

    // Execution 관련
    pub const EXECUTION_FAILED: ErrorCode = ErrorCode::new("CY", "EXEC", 1);
    pub const TIMEOUT: ErrorCode = ErrorCode::new("CY", "EXEC", 2);
    pub const RESOURCE_EXHAUSTED: ErrorCode = ErrorCode::new("CY", "EXEC", 3);
    pub const PARAMETER_NOT_FOUND: ErrorCode = ErrorCode::new("CY", "EXEC", 10);
    pub const VARIABLE_NOT_FOUND: ErrorCode = ErrorCode::new("CY", "EXEC", 11);
    pub const PROPERTY_NOT_FOUND: ErrorCode = ErrorCode::new("CY", "EXEC", 12);
    pub const INDEX_ACCESS_FAILED: ErrorCode = ErrorCode::new("CY", "EXEC", 13);
    pub const FUNCTION_EVAL_FAILED: ErrorCode = ErrorCode::new("CY", "EXEC", 14);
    pub const INVALID_ARGUMENT_COUNT: ErrorCode = ErrorCode::new("CY", "EXEC", 15);
    pub const NULL_VALUE: ErrorCode = ErrorCode::new("CY", "EXEC", 16);

    // Procedure 관련
    pub const PROCEDURE_NOT_FOUND: ErrorCode = ErrorCode::new("CY", "PROC", 1);
    pub const PROCEDURE_INVALID_ARGS: ErrorCode = ErrorCode::new("CY", "PROC", 2);
    pub const PROCEDURE_EXECUTION_FAILED: ErrorCode = ErrorCode::new("CY", "PROC", 3);

    // Type 관련
    pub const TYPE_MISMATCH: ErrorCode = ErrorCode::new("CY", "TYPE", 1);
    pub const INVALID_TYPE: ErrorCode = ErrorCode::new("CY", "TYPE", 2);

    // Cursor 관련
    pub const CURSOR_NOT_FOUND: ErrorCode = ErrorCode::new("CY", "CURSOR", 1);
    pub const CURSOR_EXPIRED: ErrorCode = ErrorCode::new("CY", "CURSOR", 2);
    pub const CURSOR_CLOSED: ErrorCode = ErrorCode::new("CY", "CURSOR", 3);
    pub const CURSOR_EXHAUSTED: ErrorCode = ErrorCode::new("CY", "CURSOR", 4);

    // SPARQL 관련
    pub const SPARQL_UNSUPPORTED: ErrorCode = ErrorCode::new("CY", "SPARQL", 1);
    pub const SPARQL_INVALID_IRI: ErrorCode = ErrorCode::new("CY", "SPARQL", 2);
    pub const SPARQL_TRANSLATION_FAILED: ErrorCode = ErrorCode::new("CY", "SPARQL", 3);

    // Config 관련 (페이지네이션 설정 등)
    pub const INVALID_PAGE_SIZE: ErrorCode = ErrorCode::new("CY", "CONFIG", 1);
    pub const INVALID_CURSOR_LIMIT: ErrorCode = ErrorCode::new("CY", "CONFIG", 2);
    pub const INVALID_TTL: ErrorCode = ErrorCode::new("CY", "CONFIG", 3);

    // Admin execution
    pub const ADMIN_SERVICE_UNAVAILABLE: ErrorCode = ErrorCode::new("CY", "ADMIN", 1);
    pub const ADMIN_UNSUPPORTED: ErrorCode = ErrorCode::new("CY", "ADMIN", 2);
    pub const ADMIN_PRINCIPAL_REQUIRED: ErrorCode = ErrorCode::new("CY", "ADMIN", 3);
    pub const ADMIN_STATE_INVARIANT: ErrorCode = ErrorCode::new("CY", "ADMIN", 4);
}

// =============================================================================
// Ontology Errors (ON)
// =============================================================================

/// 온톨로지 에러 코드
pub mod ontology {
    use super::ErrorCode;

    // Class 관련
    pub const CLASS_NOT_FOUND: ErrorCode = ErrorCode::new("ON", "CLASS", 1);
    pub const CLASS_DUPLICATE: ErrorCode = ErrorCode::new("ON", "CLASS", 2);
    pub const CLASS_SEALED: ErrorCode = ErrorCode::new("ON", "CLASS", 3);
    pub const CLASS_ABSTRACT: ErrorCode = ErrorCode::new("ON", "CLASS", 4);
    pub const CIRCULAR_INHERITANCE: ErrorCode = ErrorCode::new("ON", "CLASS", 5);
    pub const PARENT_NOT_FOUND: ErrorCode = ErrorCode::new("ON", "CLASS", 6);

    // Relation 관련
    pub const RELATION_NOT_FOUND: ErrorCode = ErrorCode::new("ON", "REL", 1);
    pub const RELATION_DUPLICATE: ErrorCode = ErrorCode::new("ON", "REL", 2);

    // Property 관련
    pub const PROPERTY_NOT_FOUND: ErrorCode = ErrorCode::new("ON", "PROP", 1);
    pub const PROPERTY_DUPLICATE: ErrorCode = ErrorCode::new("ON", "PROP", 2);
    pub const PROPERTY_DUPLICATE_IN_CLASS: ErrorCode = ErrorCode::new("ON", "PROP", 3);
    pub const INVALID_DATA_TYPE: ErrorCode = ErrorCode::new("ON", "PROP", 4);

    // Evolution 관련
    pub const EVOLUTION_FAILED: ErrorCode = ErrorCode::new("ON", "EVOL", 1);

    // Persistence 관련
    pub const PERSISTENCE_FAILED: ErrorCode = ErrorCode::new("ON", "PERS", 1);
    pub const PERSISTENCE_NOT_CONFIGURED: ErrorCode = ErrorCode::new("ON", "PERS", 2);

    // Consistency 관련
    pub const CONSISTENCY_ERROR: ErrorCode = ErrorCode::new("ON", "CONS", 1);
}

// =============================================================================
// Fulltext Errors (FT)
// =============================================================================

/// 전문 검색 에러 코드
pub mod fulltext {
    use super::ErrorCode;

    pub const INDEX_NOT_FOUND: ErrorCode = ErrorCode::new("FT", "INDEX", 1);
    pub const INDEX_CORRUPTED: ErrorCode = ErrorCode::new("FT", "INDEX", 2);
    pub const FIELD_NOT_FOUND: ErrorCode = ErrorCode::new("FT", "FIELD", 1);
    pub const QUERY_PARSE_FAILED: ErrorCode = ErrorCode::new("FT", "QUERY", 1);
    pub const SCHEMA_ERROR: ErrorCode = ErrorCode::new("FT", "SCHEMA", 1);
    pub const TOKENIZER_ERROR: ErrorCode = ErrorCode::new("FT", "TOKEN", 1);
    pub const TANTIVY_ERROR: ErrorCode = ErrorCode::new("FT", "SYS", 1);
    pub const INVALID_CONFIG: ErrorCode = ErrorCode::new("FT", "CONFIG", 1);
    pub const RECOVERY_FAILED: ErrorCode = ErrorCode::new("FT", "RECOV", 1);
}

// =============================================================================
// Vector Errors (VE)
// =============================================================================

/// 벡터 인덱스 에러 코드
pub mod vector {
    use super::ErrorCode;

    // Index 관련
    pub const INDEX_NOT_FOUND: ErrorCode = ErrorCode::new("VE", "INDEX", 1);
    pub const INDEX_CREATE_FAILED: ErrorCode = ErrorCode::new("VE", "INDEX", 2);
    pub const INDEX_CORRUPTED: ErrorCode = ErrorCode::new("VE", "INDEX", 3);

    // Dimension 관련
    pub const DIMENSION_MISMATCH: ErrorCode = ErrorCode::new("VE", "DIM", 1);
    pub const INVALID_DIMENSION: ErrorCode = ErrorCode::new("VE", "DIM", 2);

    // HNSW 관련
    pub const HNSW_BUILD_FAILED: ErrorCode = ErrorCode::new("VE", "HNSW", 1);
    pub const HNSW_SEARCH_FAILED: ErrorCode = ErrorCode::new("VE", "HNSW", 2);
    pub const HNSW_PERSISTENCE_FAILED: ErrorCode = ErrorCode::new("VE", "HNSW", 3);
    pub const HNSW_RECOVERY_FAILED: ErrorCode = ErrorCode::new("VE", "HNSW", 4);

    // Storage 관련
    pub const STORAGE_ERROR: ErrorCode = ErrorCode::new("VE", "STOR", 1);
    pub const VECTOR_NOT_FOUND: ErrorCode = ErrorCode::new("VE", "STOR", 2);
    pub const DISK_STORAGE_ERROR: ErrorCode = ErrorCode::new("VE", "STOR", 3);

    // Benchmark 관련
    pub const BENCHMARK_DATASET_ERROR: ErrorCode = ErrorCode::new("VE", "BENCH", 1);
    pub const BENCHMARK_CONFIG_ERROR: ErrorCode = ErrorCode::new("VE", "BENCH", 2);
    pub const BENCHMARK_INDEX_ERROR: ErrorCode = ErrorCode::new("VE", "BENCH", 3);
}

// =============================================================================
// Embedding Errors (EM)
// =============================================================================

/// 임베딩 에러 코드
pub mod embedding {
    use super::ErrorCode;

    pub const PROVIDER_NOT_FOUND: ErrorCode = ErrorCode::new("EM", "PROV", 1);
    pub const PROVIDER_ERROR: ErrorCode = ErrorCode::new("EM", "PROV", 2);
    pub const RATE_LIMIT: ErrorCode = ErrorCode::new("EM", "RATE", 1);
    pub const BATCH_FAILED: ErrorCode = ErrorCode::new("EM", "BATCH", 1);
    pub const DIMENSION_MISMATCH: ErrorCode = ErrorCode::new("EM", "DIM", 1);
    pub const API_ERROR: ErrorCode = ErrorCode::new("EM", "API", 1);
}

// =============================================================================
// RAG Errors (RA)
// =============================================================================

/// RAG 파이프라인 에러 코드
pub mod rag {
    use super::ErrorCode;

    // LLM 관련
    pub const LLM_PROVIDER_ERROR: ErrorCode = ErrorCode::new("RA", "LLM", 1);
    pub const LLM_GENERATION_FAILED: ErrorCode = ErrorCode::new("RA", "LLM", 2);
    pub const LLM_CONTEXT_TOO_LONG: ErrorCode = ErrorCode::new("RA", "LLM", 3);

    // Retrieval 관련
    pub const RETRIEVAL_FAILED: ErrorCode = ErrorCode::new("RA", "RET", 1);
    pub const NO_RESULTS: ErrorCode = ErrorCode::new("RA", "RET", 2);

    // Context 관련
    pub const CONTEXT_BUILD_FAILED: ErrorCode = ErrorCode::new("RA", "CTX", 1);
    pub const TEMPLATE_ERROR: ErrorCode = ErrorCode::new("RA", "CTX", 2);

    // Query 관련
    pub const QUERY_ANALYSIS_FAILED: ErrorCode = ErrorCode::new("RA", "QUERY", 1);
    pub const TEXT2CYPHER_FAILED: ErrorCode = ErrorCode::new("RA", "QUERY", 2);

    // Memory 관련
    pub const MEMORY_ERROR: ErrorCode = ErrorCode::new("RA", "MEM", 1);

    // Indexing 관련
    pub const INDEXING_FAILED: ErrorCode = ErrorCode::new("RA", "INDEX", 1);
}

// =============================================================================
// Cluster Errors (CL)
// =============================================================================

/// 클러스터 에러 코드
pub mod cluster {
    use super::ErrorCode;

    // Raft 관련
    pub const NOT_LEADER: ErrorCode = ErrorCode::new("CL", "RAFT", 1);
    pub const LOG_MISMATCH: ErrorCode = ErrorCode::new("CL", "RAFT", 2);
    pub const STALE_TERM: ErrorCode = ErrorCode::new("CL", "RAFT", 3);
    pub const ALREADY_VOTED: ErrorCode = ErrorCode::new("CL", "RAFT", 4);

    // RPC 관련
    pub const RPC_ERROR: ErrorCode = ErrorCode::new("CL", "RPC", 1);
    pub const RPC_TIMEOUT: ErrorCode = ErrorCode::new("CL", "RPC", 2);

    // Node 관련
    pub const NODE_NOT_FOUND: ErrorCode = ErrorCode::new("CL", "NODE", 1);
    pub const NODE_UNREACHABLE: ErrorCode = ErrorCode::new("CL", "NODE", 2);

    // State 관련
    pub const STATE_MACHINE_ERROR: ErrorCode = ErrorCode::new("CL", "STATE", 1);
    pub const INVALID_CONFIG: ErrorCode = ErrorCode::new("CL", "CONFIG", 1);

    // Transaction 관련
    pub const LOCK_FAILED: ErrorCode = ErrorCode::new("CL", "TX", 1);
    pub const LOCK_TIMEOUT: ErrorCode = ErrorCode::new("CL", "TX", 2);
    pub const DEADLOCK: ErrorCode = ErrorCode::new("CL", "TX", 3);
    pub const CONSISTENCY_ERROR: ErrorCode = ErrorCode::new("CL", "TX", 4);
    pub const TX_ERROR: ErrorCode = ErrorCode::new("CL", "TX", 5);

    // Failover 관련
    pub const FAILOVER_FAILED: ErrorCode = ErrorCode::new("CL", "FAIL", 1);
    pub const RECOVERY_FAILED: ErrorCode = ErrorCode::new("CL", "FAIL", 2);
    pub const HEARTBEAT_FAILED: ErrorCode = ErrorCode::new("CL", "FAIL", 3);

    // Sharding 관련
    pub const METADATA_ERROR: ErrorCode = ErrorCode::new("CL", "SHARD", 1);
    pub const SHARD_NOT_FOUND: ErrorCode = ErrorCode::new("CL", "SHARD", 2);
    pub const SHARD_ERROR: ErrorCode = ErrorCode::new("CL", "SHARD", 3);
    pub const REBALANCE_FAILED: ErrorCode = ErrorCode::new("CL", "SHARD", 4);

    // Replication 관련
    pub const REPLICATION_ERROR: ErrorCode = ErrorCode::new("CL", "REPL", 1);
    pub const REPLICA_ERROR: ErrorCode = ErrorCode::new("CL", "REPL", 2);
    pub const GRAPH_SYNC_ERROR: ErrorCode = ErrorCode::new("CL", "REPL", 3);
    pub const CONFLICT_ERROR: ErrorCode = ErrorCode::new("CL", "REPL", 4);

    // Routing 관련
    pub const CROSS_SHARD_ERROR: ErrorCode = ErrorCode::new("CL", "ROUTE", 1);
    pub const LOAD_BALANCER_ERROR: ErrorCode = ErrorCode::new("CL", "ROUTE", 2);
    pub const ROUTING_ERROR: ErrorCode = ErrorCode::new("CL", "ROUTE", 3);
    pub const CONNECTION_ERROR: ErrorCode = ErrorCode::new("CL", "ROUTE", 4);

    // Membership 관련
    pub const MEMBERSHIP_ERROR: ErrorCode = ErrorCode::new("CL", "MEMBER", 1);
    pub const MEMBERSHIP_DUPLICATE_REQUEST: ErrorCode = ErrorCode::new("CL", "MEMBER", 2);
    pub const MEMBERSHIP_STALE_VERSION: ErrorCode = ErrorCode::new("CL", "MEMBER", 3);
    pub const MEMBERSHIP_NODE_EXISTS: ErrorCode = ErrorCode::new("CL", "MEMBER", 4);
    pub const MEMBERSHIP_NODE_NOT_FOUND: ErrorCode = ErrorCode::new("CL", "MEMBER", 5);
    pub const MEMBERSHIP_INVALID_ROLE: ErrorCode = ErrorCode::new("CL", "MEMBER", 6);
    pub const MEMBERSHIP_UNSAFE_QUORUM: ErrorCode = ErrorCode::new("CL", "MEMBER", 7);
    pub const MEMBERSHIP_LEARNER_LAGGING: ErrorCode = ErrorCode::new("CL", "MEMBER", 8);
    pub const MEMBERSHIP_TRANSFER_UNAVAILABLE: ErrorCode = ErrorCode::new("CL", "MEMBER", 9);
    pub const MEMBERSHIP_INVALID_REQUEST: ErrorCode = ErrorCode::new("CL", "MEMBER", 10);
    pub const MEMBERSHIP_FORCE_POLICY_REQUIRED: ErrorCode = ErrorCode::new("CL", "MEMBER", 11);

    // Compression 관련
    pub const COMPRESSION_ERROR: ErrorCode = ErrorCode::new("CL", "COMP", 1);
}

// =============================================================================
// Cache Errors (CA)
// =============================================================================

/// 캐시 에러 코드
pub mod cache {
    use super::ErrorCode;

    // Serialization 관련
    pub const SERIALIZATION_FAILED: ErrorCode = ErrorCode::new("CA", "SER", 1);
    pub const DESERIALIZATION_FAILED: ErrorCode = ErrorCode::new("CA", "SER", 2);

    // Storage 관련
    pub const STORAGE_ERROR: ErrorCode = ErrorCode::new("CA", "STOR", 1);
    pub const STORAGE_OPEN_FAILED: ErrorCode = ErrorCode::new("CA", "STOR", 2);

    // Init 관련
    pub const INIT_FAILED: ErrorCode = ErrorCode::new("CA", "INIT", 1);
}

// =============================================================================
// Server Errors (SV)
// =============================================================================

/// 서버 에러 코드
pub mod server {
    use super::ErrorCode;

    // Registered server use
    pub const REGISTRATION_REQUIRED: ErrorCode = ErrorCode::new("SV", "REG", 1);
    pub const REGISTRATION_INVALID: ErrorCode = ErrorCode::new("SV", "REG", 2);
    pub const REGISTRATION_EDITION: ErrorCode = ErrorCode::new("SV", "REG", 3);

    // HTTP 관련
    pub const HTTP_BAD_REQUEST: ErrorCode = ErrorCode::new("SV", "HTTP", 400);
    pub const HTTP_UNAUTHORIZED: ErrorCode = ErrorCode::new("SV", "HTTP", 401);
    pub const HTTP_FORBIDDEN: ErrorCode = ErrorCode::new("SV", "HTTP", 403);
    pub const HTTP_NOT_FOUND: ErrorCode = ErrorCode::new("SV", "HTTP", 404);
    pub const HTTP_INTERNAL: ErrorCode = ErrorCode::new("SV", "HTTP", 500);

    // Bolt 관련
    pub const BOLT_PROTOCOL_ERROR: ErrorCode = ErrorCode::new("SV", "BOLT", 1);
    pub const BOLT_CONNECTION_ERROR: ErrorCode = ErrorCode::new("SV", "BOLT", 2);

    // Auth 관련
    pub const AUTH_FAILED: ErrorCode = ErrorCode::new("SV", "AUTH", 1);
    pub const TOKEN_EXPIRED: ErrorCode = ErrorCode::new("SV", "AUTH", 2);
    pub const PERMISSION_DENIED: ErrorCode = ErrorCode::new("SV", "AUTH", 3);
    pub const PRINCIPAL_INACTIVE: ErrorCode = ErrorCode::new("SV", "AUTH", 4);
    pub const SCOPE_DENIED: ErrorCode = ErrorCode::new("SV", "AUTH", 5);
    pub const AUTHORIZATION_INVARIANT: ErrorCode = ErrorCode::new("SV", "AUTH", 6);

    // Config 관련
    pub const CONFIG_PARSE_ERROR: ErrorCode = ErrorCode::new("SV", "CONFIG", 1);
    pub const CONFIG_INVALID: ErrorCode = ErrorCode::new("SV", "CONFIG", 2);

    // Secure bootstrap/runtime profile
    pub const BOOTSTRAP_INSECURE_PROFILE: ErrorCode = ErrorCode::new("SV", "BOOT", 1);
    pub const BOOTSTRAP_NON_LOOPBACK: ErrorCode = ErrorCode::new("SV", "BOOT", 2);
    pub const BOOTSTRAP_MISSING_SECRET: ErrorCode = ErrorCode::new("SV", "BOOT", 3);
    pub const BOOTSTRAP_INVALID_SECRET: ErrorCode = ErrorCode::new("SV", "BOOT", 4);
    pub const BOOTSTRAP_CLUSTER_NO_AUTH: ErrorCode = ErrorCode::new("SV", "BOOT", 5);
    pub const BOOTSTRAP_CREDENTIAL_REQUIRED: ErrorCode = ErrorCode::new("SV", "BOOT", 6);
    pub const BOOTSTRAP_CREDENTIAL_EXPIRED: ErrorCode = ErrorCode::new("SV", "BOOT", 7);
    pub const BOOTSTRAP_CREDENTIAL_CONSUMED: ErrorCode = ErrorCode::new("SV", "BOOT", 8);
    pub const BOOTSTRAP_UNSAFE_PUBLIC_PATH: ErrorCode = ErrorCode::new("SV", "BOOT", 9);
    pub const BOOTSTRAP_INVALID_PROFILE: ErrorCode = ErrorCode::new("SV", "BOOT", 10);

    // TLS/mTLS transport
    pub const TLS_CONFIGURATION_INVALID: ErrorCode = ErrorCode::new("SV", "TLS", 1);
    pub const TLS_MATERIAL_INVALID: ErrorCode = ErrorCode::new("SV", "TLS", 2);
    pub const TLS_PEER_UNTRUSTED: ErrorCode = ErrorCode::new("SV", "TLS", 3);
    pub const TLS_IDENTITY_MISMATCH: ErrorCode = ErrorCode::new("SV", "TLS", 4);
    pub const TLS_IDENTITY_EXPIRED: ErrorCode = ErrorCode::new("SV", "TLS", 5);
    pub const TLS_IDENTITY_REVOKED: ErrorCode = ErrorCode::new("SV", "TLS", 6);
    pub const TLS_WORKLOAD_REQUIRED: ErrorCode = ErrorCode::new("SV", "TLS", 7);
    pub const TLS_SECURE_TRANSPORT_REQUIRED: ErrorCode = ErrorCode::new("SV", "TLS", 8);
    pub const TLS_GENERATION_REJECTED: ErrorCode = ErrorCode::new("SV", "TLS", 9);
    pub const TLS_ROTATION_INCOMPLETE: ErrorCode = ErrorCode::new("SV", "TLS", 10);

    // CLI/서버 상태 관련
    pub const SERVER_NOT_RUNNING: ErrorCode = ErrorCode::new("SV", "STATE", 1);
    pub const SERVER_ALREADY_RUNNING: ErrorCode = ErrorCode::new("SV", "STATE", 2);
    pub const PORT_CONFLICT: ErrorCode = ErrorCode::new("SV", "STATE", 3);
    pub const SERVER_STARTUP_FAILED: ErrorCode = ErrorCode::new("SV", "STATE", 4);
    pub const SERVER_SHUTDOWN_FAILED: ErrorCode = ErrorCode::new("SV", "STATE", 5);
}

// =============================================================================
// Durable Audit Errors (AU)
// =============================================================================

pub mod audit {
    use super::ErrorCode;

    pub const JOURNAL_UNAVAILABLE: ErrorCode = ErrorCode::new("AU", "JOURNAL", 1);
    pub const CHAIN_VERIFICATION_FAILED: ErrorCode = ErrorCode::new("AU", "VERIFY", 1);
    pub const SEAL_VERIFICATION_FAILED: ErrorCode = ErrorCode::new("AU", "VERIFY", 2);
    pub const ORDER_INVARIANT: ErrorCode = ErrorCode::new("AU", "ORDER", 1);
    pub const RETENTION_INVARIANT: ErrorCode = ErrorCode::new("AU", "RETAIN", 1);
    pub const EXPORT_INVARIANT: ErrorCode = ErrorCode::new("AU", "EXPORT", 1);
}

// =============================================================================
// Data Protection Errors (DP)
// =============================================================================

pub mod data_protection {
    use super::ErrorCode;

    pub const CONFIG_INVALID: ErrorCode = ErrorCode::new("DP", "CONFIG", 1);
    pub const KEY_UNAVAILABLE: ErrorCode = ErrorCode::new("DP", "KEY", 1);
    pub const KEY_READINESS: ErrorCode = ErrorCode::new("DP", "KEY", 2);
    pub const KEY_ROLLBACK: ErrorCode = ErrorCode::new("DP", "KEY", 3);
    pub const AUTHENTICATION_FAILED: ErrorCode = ErrorCode::new("DP", "CRYPT", 1);
    pub const VOLUME_POLICY_MISMATCH: ErrorCode = ErrorCode::new("DP", "VOLUME", 1);
    pub const RESTORE_REJECTED: ErrorCode = ErrorCode::new("DP", "RESTORE", 1);
}

// =============================================================================
// Distributed Graph Errors (DG)
// =============================================================================

/// 분산 그래프 에러 코드
pub mod distributed_graph {
    use super::ErrorCode;

    // Graph 관련
    pub const GRAPH_ERROR: ErrorCode = ErrorCode::new("DG", "GRAPH", 1);
    pub const GRAPH_NOT_FOUND: ErrorCode = ErrorCode::new("DG", "GRAPH", 2);

    // Transaction 관련
    pub const TX_ERROR: ErrorCode = ErrorCode::new("DG", "TX", 1);
    pub const TX_COMMIT_FAILED: ErrorCode = ErrorCode::new("DG", "TX", 2);
    pub const TX_ROLLBACK_FAILED: ErrorCode = ErrorCode::new("DG", "TX", 3);

    // Partition 관련
    pub const PARTITION_NOT_FOUND: ErrorCode = ErrorCode::new("DG", "PART", 1);
    pub const PARTITION_ERROR: ErrorCode = ErrorCode::new("DG", "PART", 2);

    // Ghost 관련
    pub const GHOST_ERROR: ErrorCode = ErrorCode::new("DG", "GHOST", 1);
    pub const GHOST_NOT_FOUND: ErrorCode = ErrorCode::new("DG", "GHOST", 2);

    // Version 관련
    pub const VERSION_MISMATCH: ErrorCode = ErrorCode::new("DG", "VER", 1);
    pub const VERSION_ERROR: ErrorCode = ErrorCode::new("DG", "VER", 2);

    // Failover 관련
    pub const FAILOVER_ERROR: ErrorCode = ErrorCode::new("DG", "FAIL", 1);

    // Rebalance 관련
    pub const REBALANCE_ERROR: ErrorCode = ErrorCode::new("DG", "REBAL", 1);

    // Storage 관련
    pub const STORAGE_ERROR: ErrorCode = ErrorCode::new("DG", "STOR", 1);

    // Traversal 관련
    pub const TRAVERSAL_ERROR: ErrorCode = ErrorCode::new("DG", "TRAV", 1);

    // Analyzer 관련
    pub const ANALYZER_ERROR: ErrorCode = ErrorCode::new("DG", "ANAL", 1);

    // Query 관련
    pub const QUERY_ERROR: ErrorCode = ErrorCode::new("DG", "QUERY", 1);

    // Execution 관련
    pub const EXECUTION_ERROR: ErrorCode = ErrorCode::new("DG", "EXEC", 1);

    // Filter 관련
    pub const FILTER_ERROR: ErrorCode = ErrorCode::new("DG", "FILT", 1);
}

// =============================================================================
// Distributed Vector Errors (DV)
// =============================================================================

/// 분산 벡터 인덱스 에러 코드
pub mod distributed_vector {
    use super::ErrorCode;

    // Index 관련
    pub const INDEX_NOT_FOUND: ErrorCode = ErrorCode::new("DV", "INDEX", 1);
    pub const INDEX_CREATE_FAILED: ErrorCode = ErrorCode::new("DV", "INDEX", 2);

    // Shard 관련
    pub const SHARD_ERROR: ErrorCode = ErrorCode::new("DV", "SHARD", 1);
    pub const SHARD_NOT_FOUND: ErrorCode = ErrorCode::new("DV", "SHARD", 2);
    pub const SHARD_UNAVAILABLE: ErrorCode = ErrorCode::new("DV", "SHARD", 3);

    // Query 관련
    pub const QUERY_ERROR: ErrorCode = ErrorCode::new("DV", "QUERY", 1);

    // Replication 관련
    pub const REPLICATION_ERROR: ErrorCode = ErrorCode::new("DV", "REPL", 1);

    // Config 관련
    pub const CONFIG_ERROR: ErrorCode = ErrorCode::new("DV", "CONFIG", 1);

    // Storage 관련
    pub const STORAGE_ERROR: ErrorCode = ErrorCode::new("DV", "STOR", 1);

    // Snapshot 관련
    pub const SNAPSHOT_NOT_FOUND: ErrorCode = ErrorCode::new("DV", "SNAP", 1);
    pub const SNAPSHOT_ERROR: ErrorCode = ErrorCode::new("DV", "SNAP", 2);
    pub const SNAPSHOT_LOCKED: ErrorCode = ErrorCode::new("DV", "SNAP", 3);
    pub const SNAPSHOT_EXPIRED: ErrorCode = ErrorCode::new("DV", "SNAP", 4);

    // KNN 관련
    pub const KNN_NO_SHARDS: ErrorCode = ErrorCode::new("DV", "KNN", 1);
    pub const KNN_TIMEOUT: ErrorCode = ErrorCode::new("DV", "KNN", 2);
    pub const KNN_ALL_FAILED: ErrorCode = ErrorCode::new("DV", "KNN", 3);
    pub const KNN_DIMENSION_MISMATCH: ErrorCode = ErrorCode::new("DV", "KNN", 4);

    // Connection 관련
    pub const CONNECTION_FAILED: ErrorCode = ErrorCode::new("DV", "CONN", 1);
    pub const CONNECTION_TIMEOUT: ErrorCode = ErrorCode::new("DV", "CONN", 2);
}

// =============================================================================
// Computing Errors (CP)
// =============================================================================

/// 분산 컴퓨팅 (Pregel/BSP) 에러 코드
pub mod computing {
    use super::ErrorCode;

    // Pregel 관련
    pub const PREGEL_ERROR: ErrorCode = ErrorCode::new("CP", "PREGEL", 1);
    pub const SUPERSTEP_FAILED: ErrorCode = ErrorCode::new("CP", "PREGEL", 2);
    pub const AGGREGATION_FAILED: ErrorCode = ErrorCode::new("CP", "PREGEL", 3);
    pub const MAX_SUPERSTEPS_EXCEEDED: ErrorCode = ErrorCode::new("CP", "PREGEL", 4);
    pub const NO_VERTICES: ErrorCode = ErrorCode::new("CP", "PREGEL", 5);

    // BSP 관련
    pub const BSP_ERROR: ErrorCode = ErrorCode::new("CP", "BSP", 1);
    pub const BARRIER_FAILED: ErrorCode = ErrorCode::new("CP", "BSP", 2);

    // Partition 관련
    pub const PARTITION_ERROR: ErrorCode = ErrorCode::new("CP", "PART", 1);
    pub const PARTITION_NOT_FOUND: ErrorCode = ErrorCode::new("CP", "PART", 2);

    // Message 관련
    pub const MESSAGE_ERROR: ErrorCode = ErrorCode::new("CP", "MSG", 1);

    // Worker 관련
    pub const WORKER_ERROR: ErrorCode = ErrorCode::new("CP", "WORKER", 1);
    pub const WORKER_NOT_FOUND: ErrorCode = ErrorCode::new("CP", "WORKER", 2);

    // Algorithm 관련
    pub const ALGORITHM_NOT_FOUND: ErrorCode = ErrorCode::new("CP", "ALGO", 1);
    pub const ALGORITHM_FAILED: ErrorCode = ErrorCode::new("CP", "ALGO", 2);
    pub const INVALID_PARAMETER: ErrorCode = ErrorCode::new("CP", "ALGO", 3);
    pub const MISSING_PARAMETER: ErrorCode = ErrorCode::new("CP", "ALGO", 4);

    // State 관련
    pub const STATE_ERROR: ErrorCode = ErrorCode::new("CP", "STATE", 1);

    // Config 관련
    pub const CONFIG_ERROR: ErrorCode = ErrorCode::new("CP", "CONFIG", 1);

    // Checkpoint 관련
    pub const CHECKPOINT_ERROR: ErrorCode = ErrorCode::new("CP", "CKPT", 1);

    // Spill 관련
    pub const SPILL_ERROR: ErrorCode = ErrorCode::new("CP", "SPILL", 1);
    pub const MEMORY_EXCEEDED: ErrorCode = ErrorCode::new("CP", "SPILL", 2);
    pub const MAX_SPILL_FILES: ErrorCode = ErrorCode::new("CP", "SPILL", 3);

    // Load 관련
    pub const LOAD_ERROR: ErrorCode = ErrorCode::new("CP", "LOAD", 1);
    pub const LOAD_IO_ERROR: ErrorCode = ErrorCode::new("CP", "LOAD", 2);
    pub const INVALID_FORMAT: ErrorCode = ErrorCode::new("CP", "LOAD", 3);

    // Format 관련
    pub const FORMAT_ERROR: ErrorCode = ErrorCode::new("CP", "FMT", 1);
    pub const FORMAT_UNSUPPORTED: ErrorCode = ErrorCode::new("CP", "FMT", 2);
}
