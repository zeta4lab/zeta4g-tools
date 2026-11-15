//! Prelude module for convenient imports.
//!
//! This module re-exports the most commonly used types from the crate.
//!
//! # Example
//!
//! ```rust
//! use zeta4g_common::prelude::*;
//!
//! fn example() -> Result<()> {
//!     Ok(())
//! }
//! ```

// =============================================================================
// Error Handling
// =============================================================================

pub use crate::error::{ErrorCode, Result, ZetaError, codes};

// =============================================================================
// Ontology Types
// =============================================================================

pub use crate::ontology_types::{CardinalitySpec, OntologyPropertyInfo};

// =============================================================================
// Constraint Types
// =============================================================================

pub use crate::constraint_types::{CascadeAction, ReferentialAction};

// =============================================================================
// Common Types
// =============================================================================

pub use crate::types::*;
