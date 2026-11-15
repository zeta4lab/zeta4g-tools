//! Provider-neutral ingest protocol shared by indexing tools and Zeta4G servers.

use std::str::FromStr;
use std::time::Duration;

use tonic::transport::Channel;
use zeta4g_common::RuntimeProfile;
use zeta4g_transport_security::{
    ExpectedWorkloadBinding, IdentityRef, KeyMaterialRef, MaterialRef, TonicConnector, TrustRef,
    WorkloadKind, build_client_config, load_identity, load_trust, verify_workload_identity,
};

/// Generated provider-neutral ingest messages and service traits.
pub mod proto {
    tonic::include_proto!("zeta4g.ingest");
}

pub use proto::ingest_service_client::IngestServiceClient;
pub use proto::ingest_service_server::{IngestService, IngestServiceServer};
pub use tonic::Code as GrpcCode;

/// gRPC response metadata carrying the current cluster leader endpoint.
pub const LEADER_ENDPOINT_METADATA: &str = "x-zeta4g-leader-endpoint";

/// Maximum encoded payload retained by one atomic ingest session.
///
/// A session becomes one state-machine transaction in HA/GX, so bounding it
/// prevents a single apply from starving Raft heartbeats for an unbounded time.
pub const MAX_INGEST_SESSION_BYTES: usize = 32 * 1024 * 1024;

/// Connection settings for the ingest client.
#[derive(Clone)]
pub struct IngestClientConfig {
    /// Server address in `host:port` form.
    pub address: String,
    /// Connection timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// Per-request timeout in milliseconds. Zero disables the timeout.
    pub request_timeout_ms: u64,
}

impl std::fmt::Debug for IngestClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngestClientConfig")
            .field("address", &self.address)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .finish()
    }
}

impl Default for IngestClientConfig {
    fn default() -> Self {
        Self {
            address: "127.0.0.1:9046".to_owned(),
            connect_timeout_ms: 5_000,
            request_timeout_ms: 30_000,
        }
    }
}

impl IngestClientConfig {
    /// Create settings for an address.
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            ..Self::default()
        }
    }

    /// Override the connection timeout.
    pub fn with_connect_timeout(mut self, milliseconds: u64) -> Self {
        self.connect_timeout_ms = milliseconds;
        self
    }

    /// Override the request timeout.
    pub fn with_request_timeout(mut self, milliseconds: u64) -> Self {
        self.request_timeout_ms = milliseconds;
        self
    }

    async fn connect(&self) -> Result<Channel, IngestClientError> {
        let profile = std::env::var("ZETA4G_RUNTIME_PROFILE")
            .ok()
            .and_then(|value| RuntimeProfile::from_str(&value).ok())
            .unwrap_or(RuntimeProfile::Production);
        let (connector, server_name) = if profile == RuntimeProfile::LocalTest {
            (
                TonicConnector::local_test_plaintext(),
                "localhost".to_string(),
            )
        } else {
            let trust = load_trust(&TrustRef {
                roots: material_env("ZETA4G_INGEST_SERVER_ROOTS_REF")?,
                crls: material_env("ZETA4G_INGEST_SERVER_CRLS_REF")?,
            })
            .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))?;
            let identity = load_identity(&IdentityRef {
                certificate_chain: material_env("ZETA4G_INGEST_WORKLOAD_CERT_REF")?,
                private_key: key_env("ZETA4G_INGEST_WORKLOAD_KEY_REF")?,
            })
            .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))?;
            let trust_domain = required_env("ZETA4G_TRANSPORT_TRUST_DOMAIN")?;
            let cluster_id = required_env("ZETA4G_TRANSPORT_CLUSTER_ID")?;
            let workload_trust = load_trust(&TrustRef {
                roots: material_env("ZETA4G_INGEST_WORKLOAD_ROOTS_REF")?,
                crls: material_env("ZETA4G_INGEST_WORKLOAD_CRLS_REF")?,
            })
            .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))?;
            verify_workload_identity(
                &identity,
                &workload_trust,
                &ExpectedWorkloadBinding {
                    trust_domain: &trust_domain,
                    cluster_id: &cluster_id,
                    kind: WorkloadKind::Ingest,
                    subject: None,
                },
            )
            .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))?;
            let tls = build_client_config(&trust, Some(identity), &[b"h2"])
                .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))?;
            (
                TonicConnector::production(std::sync::Arc::new(tls)),
                required_env("ZETA4G_INGEST_SERVER_NAME")?,
            )
        };
        connector
            .connect(
                &self.address,
                &server_name,
                Duration::from_millis(self.connect_timeout_ms),
                Duration::from_millis(self.request_timeout_ms),
            )
            .await
            .map_err(|error| IngestClientError::ConnectionFailed(error.to_string()))
    }
}

/// Errors produced while connecting to or calling the ingest service.
#[derive(Debug, thiserror::Error)]
pub enum IngestClientError {
    /// The configured address cannot form a valid endpoint.
    #[error("invalid ingest address: {0}")]
    InvalidAddress(String),
    /// The configured authentication source or value is invalid.
    #[error("invalid ingest authentication configuration: {0}")]
    InvalidAuthentication(String),
    /// The endpoint could not be reached.
    #[error("ingest connection failed: {0}")]
    ConnectionFailed(String),
    /// The server rejected or failed an ingest request.
    #[error("ingest server error ({code}): {message}")]
    Server {
        /// Canonical gRPC status code.
        code: tonic::Code,
        /// Redacted server detail.
        message: String,
        /// Leader endpoint supplied by a follower, when available.
        leader_endpoint: Option<String>,
    },
}

impl From<tonic::Status> for IngestClientError {
    fn from(status: tonic::Status) -> Self {
        let code = status.code();
        let leader_endpoint = status
            .metadata()
            .get(LEADER_ENDPOINT_METADATA)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let detail = if status.message().is_empty() {
            code.to_string()
        } else {
            status.message().to_owned()
        };
        Self::Server {
            code,
            message: detail,
            leader_endpoint,
        }
    }
}

impl IngestClientError {
    /// Whether retrying the same idempotent request may succeed.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::ConnectionFailed(_) => true,
            Self::Server {
                code,
                leader_endpoint,
                ..
            } => {
                leader_endpoint.is_some()
                    || matches!(
                        code,
                        tonic::Code::Aborted
                            | tonic::Code::Cancelled
                            | tonic::Code::DeadlineExceeded
                            | tonic::Code::Internal
                            | tonic::Code::Unavailable
                            | tonic::Code::Unknown
                    )
            }
            Self::InvalidAddress(_) | Self::InvalidAuthentication(_) => false,
        }
    }

    /// Canonical server code when the failure came from an RPC response.
    pub fn server_code(&self) -> Option<tonic::Code> {
        match self {
            Self::Server { code, .. } => Some(*code),
            Self::InvalidAddress(_)
            | Self::InvalidAuthentication(_)
            | Self::ConnectionFailed(_) => None,
        }
    }

    /// Leader endpoint advertised by a follower response.
    pub fn leader_endpoint(&self) -> Option<&str> {
        match self {
            Self::Server {
                leader_endpoint, ..
            } => leader_endpoint.as_deref(),
            Self::InvalidAddress(_)
            | Self::InvalidAuthentication(_)
            | Self::ConnectionFailed(_) => None,
        }
    }
}

/// Thin client for the provider-neutral ingest session API.
pub struct IngestClient {
    client: IngestServiceClient<Channel>,
    current_address: String,
}

impl IngestClient {
    /// Connect to the configured server.
    pub async fn connect(config: &IngestClientConfig) -> Result<Self, IngestClientError> {
        let channel = config.connect().await?;
        Ok(Self {
            client: IngestServiceClient::new(channel),
            current_address: config.address.clone(),
        })
    }

    /// Return the address used for this connection.
    pub fn current_address(&self) -> &str {
        &self.current_address
    }

    /// Open or reconcile an ingest session.
    pub async fn open_session(
        &mut self,
        request: proto::OpenIngestSessionRequest,
    ) -> Result<proto::OpenIngestSessionResponse, IngestClientError> {
        Ok(self
            .client
            .open_ingest_session(self.authenticated_request(request))
            .await?
            .into_inner())
    }

    /// Upload one deterministic batch.
    pub async fn put_batch(
        &mut self,
        request: proto::PutIngestBatchRequest,
    ) -> Result<proto::PutIngestBatchResponse, IngestClientError> {
        Ok(self
            .client
            .put_ingest_batch(self.authenticated_request(request))
            .await?
            .into_inner())
    }

    /// Commit a session.
    pub async fn commit_session(
        &mut self,
        session_id: impl Into<String>,
    ) -> Result<proto::CommitIngestSessionResponse, IngestClientError> {
        Ok(self
            .client
            .commit_ingest_session(
                self.authenticated_request(proto::CommitIngestSessionRequest {
                    session_id: session_id.into(),
                }),
            )
            .await?
            .into_inner())
    }

    /// Abort a session.
    pub async fn abort_session(
        &mut self,
        session_id: impl Into<String>,
        reason: Option<String>,
    ) -> Result<proto::AbortIngestSessionResponse, IngestClientError> {
        Ok(self
            .client
            .abort_ingest_session(
                self.authenticated_request(proto::AbortIngestSessionRequest {
                    session_id: session_id.into(),
                    reason,
                }),
            )
            .await?
            .into_inner())
    }

    /// Read a session by id.
    pub async fn get_session(
        &mut self,
        session_id: impl Into<String>,
    ) -> Result<proto::IngestSessionResponse, IngestClientError> {
        Ok(self
            .client
            .get_ingest_session(self.authenticated_request(proto::GetIngestSessionRequest {
                session_id: session_id.into(),
            }))
            .await?
            .into_inner())
    }

    /// List sessions using server-side filters.
    pub async fn list_sessions(
        &mut self,
        request: proto::ListIngestSessionsRequest,
    ) -> Result<proto::ListIngestSessionsResponse, IngestClientError> {
        Ok(self
            .client
            .list_ingest_sessions(self.authenticated_request(request))
            .await?
            .into_inner())
    }

    fn authenticated_request<T>(&self, message: T) -> tonic::Request<T> {
        tonic::Request::new(message)
    }
}

fn required_env(name: &str) -> Result<String, IngestClientError> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            IngestClientError::InvalidAuthentication(format!("production ingest requires {name}"))
        })
}

fn material_env(name: &str) -> Result<MaterialRef, IngestClientError> {
    MaterialRef::from_str(&required_env(name)?)
        .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))
}

fn key_env(name: &str) -> Result<KeyMaterialRef, IngestClientError> {
    KeyMaterialRef::from_str(&required_env(name)?)
        .map_err(|error| IngestClientError::InvalidAuthentication(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_status_preserves_retry_and_conflict_semantics() {
        let unavailable = IngestClientError::from(tonic::Status::unavailable("temporary"));
        assert!(unavailable.is_retryable());
        assert_eq!(unavailable.server_code(), Some(tonic::Code::Unavailable));

        let conflict = IngestClientError::from(tonic::Status::already_exists("checksum differs"));
        assert!(!conflict.is_retryable());
        assert_eq!(conflict.server_code(), Some(tonic::Code::AlreadyExists));

        let oversized = IngestClientError::from(tonic::Status::resource_exhausted("too large"));
        assert!(!oversized.is_retryable());
    }

    #[test]
    fn leader_metadata_is_preserved_as_retryable_redirect() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert(LEADER_ENDPOINT_METADATA, "127.0.0.1:9146".parse()?);
        let redirect = IngestClientError::from(tonic::Status::with_metadata(
            tonic::Code::FailedPrecondition,
            "not leader",
            metadata,
        ));

        assert!(redirect.is_retryable());
        assert_eq!(redirect.leader_endpoint(), Some("127.0.0.1:9146"));
        Ok(())
    }

    #[test]
    fn config_debug_contains_no_authentication_material() {
        let config = IngestClientConfig::new("127.0.0.1:9046");
        let output = format!("{config:?}");
        assert!(output.contains("127.0.0.1:9046"));
        assert!(!output.contains("credential"));
    }
}
