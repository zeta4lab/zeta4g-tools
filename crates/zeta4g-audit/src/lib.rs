//! Protocol-independent durable audit events, hash chains and segment seals.
//!
//! This crate deliberately contains no storage, server, transport or Raft
//! dependencies. Callers persist [`AuditRecord`] values only after constructing
//! them through [`AuditChain`], which enforces ordering and digest continuity.

use std::fmt;

use ring::hmac;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

/// Current canonical event schema.
pub const AUDIT_SCHEMA_VERSION: u16 = 1;
const GENESIS_DIGEST: AuditDigest = AuditDigest([0; 32]);
const MAX_IDENTIFIER_LENGTH: usize = 160;
const MAX_CORRELATION_LENGTH: usize = 128;

/// Audit contract failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditError {
    #[error("invalid audit identifier")]
    InvalidIdentifier,
    #[error("invalid audit correlation identifier")]
    InvalidCorrelationId,
    #[error("unsupported audit schema version")]
    UnsupportedSchema,
    #[error("audit event invariant is invalid")]
    InvalidEvent,
    #[error("audit sequence is not contiguous")]
    SequenceViolation,
    #[error("audit chain digest does not match")]
    DigestMismatch,
    #[error("audit chain previous digest does not match")]
    PreviousDigestMismatch,
    #[error("audit segment range is invalid")]
    InvalidSegment,
    #[error("audit segment seal is invalid")]
    InvalidSeal,
}

/// Validated, non-secret stable identifier used by an audit event.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct AuditId(String);

impl AuditId {
    /// Creates a stable identifier. Identifiers start with a lowercase ASCII
    /// letter and then contain lowercase ASCII, digits, `.`, `-` or `_`.
    pub fn new(value: impl Into<String>) -> Result<Self, AuditError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_IDENTIFIER_LENGTH
            && value
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase())
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
            });
        if !valid {
            return Err(AuditError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    /// Returns the stable serialized value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuditId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("AuditId").field(&self.0).finish()
    }
}

impl fmt::Display for AuditId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AuditId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Cross-protocol request or operation correlation identifier.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CorrelationId(String);

impl CorrelationId {
    /// Generates a server-owned UUIDv7 correlation identifier.
    pub fn generate() -> Self {
        Self(Uuid::now_v7().to_string())
    }

    /// Validates a propagated identifier without retaining raw headers.
    pub fn parse(value: impl Into<String>) -> Result<Self, AuditError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_CORRELATION_LENGTH
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_:".contains(&byte));
        if !valid {
            return Err(AuditError::InvalidCorrelationId);
        }
        Ok(Self(value))
    }

    /// Returns the serialized value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CorrelationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CorrelationId")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for CorrelationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CorrelationId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

/// Required audit classification emitted for a registered decision or change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditClass {
    PublicException,
    Authentication,
    DataRead,
    DataMutation,
    SchemaMutation,
    Administration,
    PrivilegeChange,
    ClusterOperation,
    InternalReplication,
    Operational,
}

/// Storage and ordering domain of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalKind {
    Consensus,
    NodeLocal,
}

/// Publicly safe event outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditOutcome {
    Succeeded,
    Denied { reason: AuditId },
    Failed { error_code: AuditId },
    Intent,
    Gap { first_timestamp: i64, count: u64 },
}

/// Optional allowlisted state summary. It contains no raw domain object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSummary {
    pub state: Option<AuditId>,
    pub digest: Option<AuditDigest>,
}

/// Event fields known before durable ordering is assigned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema_version: u16,
    pub journal: JournalKind,
    pub cluster_id: AuditId,
    pub node_id: AuditId,
    pub node_epoch: u64,
    pub occurred_at: i64,
    pub action: AuditId,
    pub class: AuditClass,
    pub actor_id: Option<AuditId>,
    pub actor_kind: Option<AuditId>,
    pub resource_kind: AuditId,
    pub resource_id: AuditId,
    pub outcome: AuditOutcome,
    pub correlation_id: CorrelationId,
    pub before: Option<StateSummary>,
    pub after: Option<StateSummary>,
}

impl AuditEvent {
    /// Starts an event using the only accepted schema version.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        journal: JournalKind,
        cluster_id: AuditId,
        node_id: AuditId,
        node_epoch: u64,
        occurred_at: i64,
        action: AuditId,
        class: AuditClass,
        resource_kind: AuditId,
        resource_id: AuditId,
        outcome: AuditOutcome,
        correlation_id: CorrelationId,
    ) -> Self {
        Self {
            schema_version: AUDIT_SCHEMA_VERSION,
            journal,
            cluster_id,
            node_id,
            node_epoch,
            occurred_at,
            action,
            class,
            actor_id: None,
            actor_kind: None,
            resource_kind,
            resource_id,
            outcome,
            correlation_id,
            before: None,
            after: None,
        }
    }

    /// Adds a non-secret actor identity.
    pub fn with_actor(mut self, id: AuditId, kind: AuditId) -> Self {
        self.actor_id = Some(id);
        self.actor_kind = Some(kind);
        self
    }

    /// Adds allowlisted state summaries.
    pub fn with_state(mut self, before: Option<StateSummary>, after: Option<StateSummary>) -> Self {
        self.before = before;
        self.after = after;
        self
    }

    /// Verifies closed-schema invariants after construction or deserialization.
    pub fn validate(&self) -> Result<(), AuditError> {
        if self.schema_version != AUDIT_SCHEMA_VERSION
            || (self.journal == JournalKind::NodeLocal && self.node_epoch == 0)
        {
            return Err(if self.schema_version != AUDIT_SCHEMA_VERSION {
                AuditError::UnsupportedSchema
            } else {
                AuditError::InvalidEvent
            });
        }
        if self.actor_id.is_some() != self.actor_kind.is_some()
            || matches!(self.outcome, AuditOutcome::Gap { count: 0, .. })
        {
            return Err(AuditError::InvalidEvent);
        }
        Ok(())
    }
}

/// SHA-256 digest represented as fixed bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditDigest([u8; 32]);

impl AuditDigest {
    /// Returns the fixed digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses an exact 32-byte digest.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, AuditError> {
        let value: [u8; 32] = bytes.try_into().map_err(|_| AuditError::DigestMismatch)?;
        Ok(Self(value))
    }
}

impl fmt::Debug for AuditDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

impl fmt::Display for AuditDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

/// Durably ordered event with its chain proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub sequence: u64,
    pub committed_at: i64,
    pub previous_digest: AuditDigest,
    pub digest: AuditDigest,
    pub event: AuditEvent,
}

/// Mutable chain head reconstructed from a verified journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditChain {
    next_sequence: u64,
    previous_digest: AuditDigest,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self {
            next_sequence: 1,
            previous_digest: GENESIS_DIGEST,
        }
    }
}

impl AuditChain {
    /// Reconstructs a chain head from persisted metadata.
    pub fn resume(last_sequence: u64, last_digest: AuditDigest) -> Result<Self, AuditError> {
        Ok(Self {
            next_sequence: last_sequence
                .checked_add(1)
                .ok_or(AuditError::SequenceViolation)?,
            previous_digest: last_digest,
        })
    }

    /// Returns the sequence to assign to the next event.
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Returns the current chain head.
    pub const fn previous_digest(&self) -> AuditDigest {
        self.previous_digest
    }

    /// Appends one event and advances the in-memory head.
    pub fn append(
        &mut self,
        event: AuditEvent,
        committed_at: i64,
    ) -> Result<AuditRecord, AuditError> {
        event.validate()?;
        let sequence = self.next_sequence;
        let digest = record_digest(sequence, committed_at, self.previous_digest, &event);
        let record = AuditRecord {
            sequence,
            committed_at,
            previous_digest: self.previous_digest,
            digest,
            event,
        };
        self.next_sequence = sequence
            .checked_add(1)
            .ok_or(AuditError::SequenceViolation)?;
        self.previous_digest = digest;
        Ok(record)
    }
}

/// Verifies complete ordering and digest continuity.
pub fn verify_records(records: &[AuditRecord]) -> Result<Option<AuditDigest>, AuditError> {
    let mut sequence = 1_u64;
    let mut previous = GENESIS_DIGEST;
    for record in records {
        record.event.validate()?;
        if record.sequence != sequence {
            return Err(AuditError::SequenceViolation);
        }
        if record.previous_digest != previous {
            return Err(AuditError::PreviousDigestMismatch);
        }
        let expected = record_digest(
            record.sequence,
            record.committed_at,
            record.previous_digest,
            &record.event,
        );
        if record.digest != expected {
            return Err(AuditError::DigestMismatch);
        }
        sequence = sequence
            .checked_add(1)
            .ok_or(AuditError::SequenceViolation)?;
        previous = record.digest;
    }
    Ok(records.last().map(|record| record.digest))
}

/// Closed immutable journal range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentAnchor {
    pub journal: JournalKind,
    pub cluster_id: AuditId,
    pub node_id: AuditId,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub last_digest: AuditDigest,
    pub key_id: AuditId,
    pub key_version: u64,
    pub seal: Vec<u8>,
}

/// Dedicated audit-seal key. Its material is never printable or serializable.
#[derive(Clone)]
pub struct AuditSealKey([u8; 32]);

impl AuditSealKey {
    /// Constructs a key from exactly 32 bytes.
    pub const fn new(material: [u8; 32]) -> Self {
        Self(material)
    }
}

impl fmt::Debug for AuditSealKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuditSealKey([REDACTED])")
    }
}

impl Drop for AuditSealKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SegmentAnchor {
    /// Closes and seals a non-empty contiguous range.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        journal: JournalKind,
        cluster_id: AuditId,
        node_id: AuditId,
        first_sequence: u64,
        last_sequence: u64,
        last_digest: AuditDigest,
        key_id: AuditId,
        key_version: u64,
        key: &AuditSealKey,
    ) -> Result<Self, AuditError> {
        if first_sequence == 0 || last_sequence < first_sequence || key_version == 0 {
            return Err(AuditError::InvalidSegment);
        }
        let mut anchor = Self {
            journal,
            cluster_id,
            node_id,
            first_sequence,
            last_sequence,
            last_digest,
            key_id,
            key_version,
            seal: Vec::new(),
        };
        let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &key.0);
        anchor.seal = hmac::sign(&signing_key, &anchor.canonical_bytes())
            .as_ref()
            .to_vec();
        Ok(anchor)
    }

    /// Verifies the HMAC seal and range invariants.
    pub fn verify(&self, key: &AuditSealKey) -> Result<(), AuditError> {
        if self.first_sequence == 0
            || self.last_sequence < self.first_sequence
            || self.key_version == 0
        {
            return Err(AuditError::InvalidSegment);
        }
        let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &key.0);
        hmac::verify(&signing_key, &self.canonical_bytes(), &self.seal)
            .map_err(|_| AuditError::InvalidSeal)
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_bytes(&mut bytes, b"zeta4g-audit-segment-v1");
        push_u8(&mut bytes, journal_tag(self.journal));
        push_string(&mut bytes, self.cluster_id.as_str());
        push_string(&mut bytes, self.node_id.as_str());
        push_u64(&mut bytes, self.first_sequence);
        push_u64(&mut bytes, self.last_sequence);
        push_bytes(&mut bytes, self.last_digest.as_bytes());
        push_string(&mut bytes, self.key_id.as_str());
        push_u64(&mut bytes, self.key_version);
        bytes
    }
}

fn record_digest(
    sequence: u64,
    committed_at: i64,
    previous_digest: AuditDigest,
    event: &AuditEvent,
) -> AuditDigest {
    let mut bytes = Vec::new();
    push_bytes(&mut bytes, b"zeta4g-audit-record-v1");
    push_u64(&mut bytes, sequence);
    push_i64(&mut bytes, committed_at);
    push_bytes(&mut bytes, previous_digest.as_bytes());
    canonical_event_bytes(&mut bytes, event);
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    AuditDigest(digest)
}

fn canonical_event_bytes(bytes: &mut Vec<u8>, event: &AuditEvent) {
    push_u16(bytes, event.schema_version);
    push_u8(bytes, journal_tag(event.journal));
    push_string(bytes, event.cluster_id.as_str());
    push_string(bytes, event.node_id.as_str());
    push_u64(bytes, event.node_epoch);
    push_i64(bytes, event.occurred_at);
    push_string(bytes, event.action.as_str());
    push_u8(bytes, audit_class_tag(event.class));
    push_optional_id(bytes, event.actor_id.as_ref());
    push_optional_id(bytes, event.actor_kind.as_ref());
    push_string(bytes, event.resource_kind.as_str());
    push_string(bytes, event.resource_id.as_str());
    push_outcome(bytes, &event.outcome);
    push_string(bytes, event.correlation_id.as_str());
    push_optional_state(bytes, event.before.as_ref());
    push_optional_state(bytes, event.after.as_ref());
}

fn push_outcome(bytes: &mut Vec<u8>, outcome: &AuditOutcome) {
    match outcome {
        AuditOutcome::Succeeded => push_u8(bytes, 0),
        AuditOutcome::Denied { reason } => {
            push_u8(bytes, 1);
            push_string(bytes, reason.as_str());
        }
        AuditOutcome::Failed { error_code } => {
            push_u8(bytes, 2);
            push_string(bytes, error_code.as_str());
        }
        AuditOutcome::Intent => push_u8(bytes, 3),
        AuditOutcome::Gap {
            first_timestamp,
            count,
        } => {
            push_u8(bytes, 4);
            push_i64(bytes, *first_timestamp);
            push_u64(bytes, *count);
        }
    }
}

fn push_optional_id(bytes: &mut Vec<u8>, value: Option<&AuditId>) {
    match value {
        Some(value) => {
            push_u8(bytes, 1);
            push_string(bytes, value.as_str());
        }
        None => push_u8(bytes, 0),
    }
}

fn push_optional_state(bytes: &mut Vec<u8>, value: Option<&StateSummary>) {
    match value {
        Some(value) => {
            push_u8(bytes, 1);
            push_optional_id(bytes, value.state.as_ref());
            match value.digest {
                Some(digest) => {
                    push_u8(bytes, 1);
                    push_bytes(bytes, digest.as_bytes());
                }
                None => push_u8(bytes, 0),
            }
        }
        None => push_u8(bytes, 0),
    }
}

const fn journal_tag(value: JournalKind) -> u8 {
    match value {
        JournalKind::Consensus => 0,
        JournalKind::NodeLocal => 1,
    }
}

const fn audit_class_tag(value: AuditClass) -> u8 {
    match value {
        AuditClass::PublicException => 0,
        AuditClass::Authentication => 1,
        AuditClass::DataRead => 2,
        AuditClass::DataMutation => 3,
        AuditClass::SchemaMutation => 4,
        AuditClass::Administration => 5,
        AuditClass::PrivilegeChange => 6,
        AuditClass::ClusterOperation => 7,
        AuditClass::InternalReplication => 8,
        AuditClass::Operational => 9,
    }
}

fn push_u8(bytes: &mut Vec<u8>, value: u8) {
    bytes.push(value);
}

fn push_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn push_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn push_i64(bytes: &mut Vec<u8>, value: i64) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn push_string(bytes: &mut Vec<u8>, value: &str) {
    push_bytes(bytes, value.as_bytes());
}

fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
    bytes.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(action: &str) -> Result<AuditEvent, AuditError> {
        Ok(AuditEvent::new(
            JournalKind::NodeLocal,
            AuditId::new("cluster.test")?,
            AuditId::new("node.test")?,
            1,
            1_000,
            AuditId::new(action)?,
            AuditClass::Authentication,
            AuditId::new("system")?,
            AuditId::new("system")?,
            AuditOutcome::Succeeded,
            CorrelationId::parse("018f00ab-1234-7000-8000-000000000000")?,
        ))
    }

    #[test]
    fn rejects_unbounded_or_unsafe_ids() {
        assert_eq!(AuditId::new("Upper"), Err(AuditError::InvalidIdentifier));
        assert_eq!(
            CorrelationId::parse("contains space"),
            Err(AuditError::InvalidCorrelationId)
        );
    }

    #[test]
    fn rejects_unknown_schema_and_zero_node_epoch() -> Result<(), AuditError> {
        let mut unknown = event("auth.login")?;
        unknown.schema_version = AUDIT_SCHEMA_VERSION.saturating_add(1);
        let mut chain = AuditChain::default();
        assert_eq!(
            chain.append(unknown, 1_001),
            Err(AuditError::UnsupportedSchema)
        );

        let mut zero_epoch = event("auth.login")?;
        zero_epoch.node_epoch = 0;
        assert_eq!(
            chain.append(zero_epoch, 1_001),
            Err(AuditError::InvalidEvent)
        );
        Ok(())
    }

    #[test]
    fn chain_detects_mutation_deletion_and_reorder() -> Result<(), AuditError> {
        let mut chain = AuditChain::default();
        let first = chain.append(event("auth.login")?, 1_001)?;
        let second = chain.append(event("auth.logout")?, 1_002)?;
        verify_records(&[first.clone(), second.clone()])?;

        let mut mutated = second.clone();
        mutated.event.occurred_at = 3;
        assert_eq!(
            verify_records(&[first.clone(), mutated]),
            Err(AuditError::DigestMismatch)
        );
        assert_eq!(
            verify_records(std::slice::from_ref(&second)),
            Err(AuditError::SequenceViolation)
        );
        assert_eq!(
            verify_records(&[second, first]),
            Err(AuditError::SequenceViolation)
        );
        Ok(())
    }

    #[test]
    fn segment_seal_detects_anchor_rewrite() -> Result<(), AuditError> {
        let key = AuditSealKey::new([7; 32]);
        let mut anchor = SegmentAnchor::seal(
            JournalKind::Consensus,
            AuditId::new("cluster.test")?,
            AuditId::new("node.test")?,
            1,
            10,
            AuditDigest([9; 32]),
            AuditId::new("audit.primary")?,
            1,
            &key,
        )?;
        anchor.verify(&key)?;
        anchor.last_sequence = 11;
        assert_eq!(anchor.verify(&key), Err(AuditError::InvalidSeal));
        Ok(())
    }

    #[test]
    fn serialized_event_contains_only_allowlisted_fields() -> Result<(), Box<dyn std::error::Error>>
    {
        let event = event("auth.login")?;
        let serialized = serde_json::to_string(&event)?;
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("token"));
        assert!(!serialized.contains("query"));
        Ok(())
    }
}
