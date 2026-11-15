//! Typed payload replicated as one Raft command for an atomic RAG commit.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage_profile::StorageProfile;

pub const GRAPH_EXTERNAL_ID_PROPERTY: &str = "__zeta4g_external_id";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IngestMutation {
    Upsert,
    ReplaceSource,
    DeleteSource,
}

/// Deterministically maps an external graph identity to the canonical numeric
/// GraphEngine identity used on every replicated node.
pub fn stable_graph_entity_id(value: &str) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x100000001b3;

    let mut hash = FNV_OFFSET;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntegratedRagCommit {
    pub profile: StorageProfile,
    pub mutation: IngestMutation,
    pub database: String,
    pub index_name: String,
    pub source_id: String,
    pub source_revision: Option<String>,
    pub idempotency_key: String,
    pub metadata_json: Option<String>,
    pub documents: Vec<IntegratedDocument>,
    pub chunks: Vec<IntegratedChunk>,
    pub fulltexts: Vec<IntegratedFulltext>,
    pub vectors: Vec<IntegratedVector>,
    pub graph_nodes: Vec<IntegratedGraphNode>,
    pub graph_edges: Vec<IntegratedGraphEdge>,
    pub claims: Vec<IntegratedClaim>,
    pub reports: Vec<IntegratedReport>,
}

impl IntegratedRagCommit {
    /// Hash the complete canonical write payload replicated through Raft.
    /// The digest is persisted with the idempotency key so a key can never
    /// acknowledge a different set of storage mutations after restart.
    pub fn payload_digest(&self) -> Result<String, serde_json::Error> {
        let encoded = serde_json::to_vec(self)?;
        let mut hasher = Sha256::new();
        hasher.update(encoded);
        Ok(hex::encode(hasher.finalize()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratedDocument {
    pub document_id: String,
    pub source_id: String,
    pub uri: String,
    pub title: Option<String>,
    pub metadata_json: Option<String>,
    pub checksum: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratedChunk {
    pub chunk_id: String,
    pub document_id: String,
    pub ordinal: u32,
    pub text: String,
    pub metadata_json: Option<String>,
    pub checksum: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratedFulltext {
    pub chunk_id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntegratedVector {
    pub chunk_id: String,
    pub vector: Vec<f32>,
    pub dimension: u32,
    pub model_id: String,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratedGraphNode {
    pub node_id: String,
    pub labels: Vec<String>,
    pub properties_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratedGraphEdge {
    pub edge_id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    pub edge_type: String,
    pub properties_json: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntegratedClaim {
    pub claim_id: String,
    pub chunk_id: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub confidence: f32,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratedReport {
    pub report_id: String,
    pub community_id: String,
    pub title: String,
    pub summary: String,
    pub findings: Vec<String>,
    pub metadata_json: Option<String>,
}
