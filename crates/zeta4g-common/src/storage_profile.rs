//! Storage profiles and their atomic write-surface contracts.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Product-level persistence profile for one database operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StorageProfile {
    /// Property graph operation. Semantic indexes participate only when declared.
    Graph,
    /// Corpus operation backed by both fulltext and vector search.
    Rag,
    /// Corpus and graph operation backed by fulltext, vector, and ontology.
    GraphRag,
}

/// Persistent surfaces prepared for one atomic commit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteSurfaceSet {
    corpus: bool,
    graph: bool,
    fulltext: bool,
    vector: bool,
    ontology: bool,
    ingest_ledger: bool,
}

impl WriteSurfaceSet {
    /// Empty set used while component changes are being prepared.
    pub const fn new() -> Self {
        Self {
            corpus: false,
            graph: false,
            fulltext: false,
            vector: false,
            ontology: false,
            ingest_ledger: false,
        }
    }

    pub const fn with_corpus(mut self) -> Self {
        self.corpus = true;
        self
    }

    pub const fn with_graph(mut self) -> Self {
        self.graph = true;
        self
    }

    pub const fn with_fulltext(mut self) -> Self {
        self.fulltext = true;
        self
    }

    pub const fn with_vector(mut self) -> Self {
        self.vector = true;
        self
    }

    pub const fn with_ontology(mut self) -> Self {
        self.ontology = true;
        self
    }

    pub const fn with_ingest_ledger(mut self) -> Self {
        self.ingest_ledger = true;
        self
    }

    pub const fn has_corpus(self) -> bool {
        self.corpus
    }

    pub const fn has_graph(self) -> bool {
        self.graph
    }

    pub const fn has_fulltext(self) -> bool {
        self.fulltext
    }

    pub const fn has_vector(self) -> bool {
        self.vector
    }

    pub const fn has_ontology(self) -> bool {
        self.ontology
    }

    pub const fn has_ingest_ledger(self) -> bool {
        self.ingest_ledger
    }
}

/// Invalid combination of a profile and prepared persistent surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StorageProfileError {
    /// A surface required by the selected profile was not prepared.
    #[error("{profile:?} commit requires the {surface} surface")]
    MissingSurface {
        profile: StorageProfile,
        surface: &'static str,
    },
    /// A surface forbidden by the selected profile was included.
    #[error("{profile:?} commit does not permit the {surface} surface")]
    ForbiddenSurface {
        profile: StorageProfile,
        surface: &'static str,
    },
}

impl StorageProfile {
    /// Validate the exact atomic persistence boundary before opening a write transaction.
    pub fn validate(self, surfaces: WriteSurfaceSet) -> Result<(), StorageProfileError> {
        match self {
            Self::Graph => {
                require(self, surfaces.has_graph(), "graph")?;
                forbid(self, surfaces.has_corpus(), "corpus")?;
                forbid(self, surfaces.has_ingest_ledger(), "ingest ledger")?;
            }
            Self::Rag => {
                require(self, surfaces.has_corpus(), "corpus")?;
                require(self, surfaces.has_fulltext(), "fulltext")?;
                require(self, surfaces.has_vector(), "vector")?;
                require(self, surfaces.has_ingest_ledger(), "ingest ledger")?;
                forbid(self, surfaces.has_graph(), "graph")?;
                forbid(self, surfaces.has_ontology(), "ontology")?;
            }
            Self::GraphRag => {
                require(self, surfaces.has_corpus(), "corpus")?;
                require(self, surfaces.has_graph(), "graph")?;
                require(self, surfaces.has_fulltext(), "fulltext")?;
                require(self, surfaces.has_vector(), "vector")?;
                require(self, surfaces.has_ontology(), "ontology")?;
                require(self, surfaces.has_ingest_ledger(), "ingest ledger")?;
            }
        }
        Ok(())
    }
}

fn require(
    profile: StorageProfile,
    present: bool,
    surface: &'static str,
) -> Result<(), StorageProfileError> {
    if present {
        Ok(())
    } else {
        Err(StorageProfileError::MissingSurface { profile, surface })
    }
}

fn forbid(
    profile: StorageProfile,
    present: bool,
    surface: &'static str,
) -> Result<(), StorageProfileError> {
    if present {
        Err(StorageProfileError::ForbiddenSurface { profile, surface })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_requires_only_graph_and_allows_declared_semantic_indexes() {
        let graph = WriteSurfaceSet::new().with_graph();
        assert!(StorageProfile::Graph.validate(graph).is_ok());
        assert!(
            StorageProfile::Graph
                .validate(graph.with_fulltext().with_vector().with_ontology())
                .is_ok()
        );
        assert!(matches!(
            StorageProfile::Graph.validate(WriteSurfaceSet::new()),
            Err(StorageProfileError::MissingSurface {
                surface: "graph",
                ..
            })
        ));
    }

    #[test]
    fn rag_requires_corpus_fulltext_vector_and_ledger_without_graph() {
        let rag = WriteSurfaceSet::new()
            .with_corpus()
            .with_fulltext()
            .with_vector()
            .with_ingest_ledger();
        assert!(StorageProfile::Rag.validate(rag).is_ok());
        assert!(matches!(
            StorageProfile::Rag.validate(rag.with_graph()),
            Err(StorageProfileError::ForbiddenSurface {
                surface: "graph",
                ..
            })
        ));
        assert!(matches!(
            StorageProfile::Rag.validate(rag.with_ontology()),
            Err(StorageProfileError::ForbiddenSurface {
                surface: "ontology",
                ..
            })
        ));
    }

    #[test]
    fn graph_rag_requires_every_consistent_surface() {
        let complete = WriteSurfaceSet::new()
            .with_corpus()
            .with_graph()
            .with_fulltext()
            .with_vector()
            .with_ontology()
            .with_ingest_ledger();
        assert!(StorageProfile::GraphRag.validate(complete).is_ok());

        let without_vector = WriteSurfaceSet::new()
            .with_corpus()
            .with_graph()
            .with_fulltext()
            .with_ontology()
            .with_ingest_ledger();
        assert!(matches!(
            StorageProfile::GraphRag.validate(without_vector),
            Err(StorageProfileError::MissingSurface {
                surface: "vector",
                ..
            })
        ));
    }
}
