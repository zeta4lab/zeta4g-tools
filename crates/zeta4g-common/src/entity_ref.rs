//! Canonical identity of data indexed by derived semantic search surfaces.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalEntityRef {
    CorpusChunk {
        document_id: String,
        chunk_id: String,
    },
    GraphNode {
        element_id: String,
    },
}

impl CanonicalEntityRef {
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::CorpusChunk {
                document_id,
                chunk_id,
            } if document_id.trim().is_empty() || chunk_id.trim().is_empty() => {
                Err("corpus document_id and chunk_id must not be empty")
            }
            Self::GraphNode { element_id } if element_id.trim().is_empty() => {
                Err("graph element_id must not be empty")
            }
            _ => Ok(()),
        }
    }
}
