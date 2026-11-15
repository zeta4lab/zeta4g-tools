//! Zeta4G CLI gRPC Protocol
//!
//! CLI용 gRPC 서비스 프로토콜 정의
//!
//! ## 서비스 목록
//!
//! - `AdminService`: 데이터베이스 관리 (Base+)
//! - `OntologyService`: 온톨로지 관리 (Base+)
//! - `SchemaEvolveService`: 스키마 진화 (Base+)
//! - `VectorService`: 논리 DB의 파생 벡터 인덱스 검색 (Base+)
//! - `FulltextService`: 전문 검색 관리 (Base+)
//! - `ClusterService`: 클러스터 관리 (HA+)
//! - `ComputingService`: 분산 컴퓨팅 관리 (GX)

// Macros (must be declared before other modules that use them)
#[macro_use]
mod macros;
pub mod credential;

/// Generated gRPC code - Admin
pub mod admin {
    tonic::include_proto!("zeta4g.admin");
}

/// Generated gRPC code - Ontology
pub mod ontology {
    tonic::include_proto!("zeta4g.ontology");
}

/// Generated gRPC code - Schema Evolve
pub mod schema_evolve {
    tonic::include_proto!("zeta4g.schema_evolve");
}

/// Generated gRPC code - Vector
pub mod vector {
    tonic::include_proto!("zeta4g.vector");
}

/// Generated gRPC code - Fulltext
pub mod fulltext {
    tonic::include_proto!("zeta4g.fulltext");
}

/// Generated gRPC code - Cluster
pub mod cluster {
    tonic::include_proto!("zeta4g.cluster");
}

/// Generated gRPC code - Computing
pub mod computing {
    tonic::include_proto!("zeta4g.computing");
}

/// Generated gRPC code - Distributed (GX Edition)
pub mod distributed {
    tonic::include_proto!("zeta4g.distributed");
}

// Admin service re-exports
pub use admin::admin_service_client::AdminServiceClient;
pub use admin::admin_service_server::{AdminService, AdminServiceServer};

// Ontology service re-exports
pub use ontology::ontology_service_client::OntologyServiceClient;
pub use ontology::ontology_service_server::{OntologyService, OntologyServiceServer};

// Schema Evolve service re-exports
pub use schema_evolve::schema_evolve_service_client::SchemaEvolveServiceClient;
pub use schema_evolve::schema_evolve_service_server::{
    SchemaEvolveService, SchemaEvolveServiceServer,
};

// Vector service re-exports
pub use vector::vector_service_client::VectorServiceClient;
pub use vector::vector_service_server::{VectorService, VectorServiceServer};

// Fulltext service re-exports
pub use fulltext::fulltext_service_client::FulltextServiceClient;
pub use fulltext::fulltext_service_server::{FulltextService, FulltextServiceServer};

// Cluster service re-exports
pub use cluster::cluster_service_client::ClusterServiceClient;
pub use cluster::cluster_service_server::{ClusterService, ClusterServiceServer};

// Cluster Internal service re-exports (query/indexing forwarding)
pub use cluster::cluster_internal_service_client::ClusterInternalServiceClient;
pub use cluster::cluster_internal_service_server::{
    ClusterInternalService, ClusterInternalServiceServer,
};

// Computing service re-exports
pub use computing::computing_service_client::ComputingServiceClient;
pub use computing::computing_service_server::{ComputingService, ComputingServiceServer};

// Distributed Graph service re-exports (GX Edition)
pub use distributed::distributed_graph_service_client::DistributedGraphServiceClient;
pub use distributed::distributed_graph_service_server::{
    DistributedGraphService, DistributedGraphServiceServer,
};

// Distributed Vector service re-exports (GX Edition)
pub use distributed::distributed_vector_service_client::DistributedVectorServiceClient;
pub use distributed::distributed_vector_service_server::{
    DistributedVectorService, DistributedVectorServiceServer,
};

// Distributed Fulltext service re-exports (GX Edition)
pub use distributed::distributed_fulltext_service_client::DistributedFulltextServiceClient;
pub use distributed::distributed_fulltext_service_server::{
    DistributedFulltextService, DistributedFulltextServiceServer,
};

// =============================================================================
// Client Module
// =============================================================================

pub mod client;

pub use client::{
    AdminClient, ClusterClient, ComputingClient, FulltextClient, GrpcClientConfig, GrpcClientError,
    OntologyClient, SchemaEvolveClient, VectorClient,
};
