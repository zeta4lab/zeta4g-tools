//! gRPC Client Module
//!
//! CLI에서 사용하는 gRPC 클라이언트 유틸리티

mod admin_client;
mod cluster_client;
mod computing_client;
mod config;
mod fulltext_client;
mod ontology_client;
mod schema_evolve_client;
mod vector_client;

pub use admin_client::AdminClient;
pub use cluster_client::ClusterClient;
pub use computing_client::ComputingClient;
pub(crate) use config::BearerInterceptor;
pub use config::{GrpcClientConfig, GrpcClientError};
pub use fulltext_client::FulltextClient;
pub use ontology_client::OntologyClient;
pub use schema_evolve_client::SchemaEvolveClient;
pub use vector_client::VectorClient;

pub(crate) type AuthenticatedChannel =
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, BearerInterceptor>;
