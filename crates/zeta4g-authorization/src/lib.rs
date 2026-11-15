//! Protocol-independent authorization and registered surface inventory.
//!
//! Authentication adapters resolve credentials into [`Principal`] values and
//! resource adapters resolve caller input into [`Resource`] values. This crate
//! owns the one default-deny decision and the machine-readable description of
//! every protocol surface; it does not parse credentials or access storage.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
pub use zeta4g_audit::AuditClass;
use zeta4g_common::error::codes;

/// Stable identifier used by policies, protocol adapters, tests, and threat models.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct StableId(String);

impl StableId {
    /// Creates a validated stable identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= 160
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
            })
            && value
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase());
        if !valid {
            return Err(AuthorizationError::InvalidStableId(value));
        }
        Ok(Self(value))
    }

    /// Returns the serialized identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for StableId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Display for StableId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Canonical action identifier.
pub type ActionId = StableId;
/// Canonical permission identifier.
pub type PermissionId = StableId;
/// Canonical opaque principal identifier.
pub type PrincipalId = StableId;
/// Canonical tenant identifier.
pub type TenantId = StableId;
/// Canonical database identifier.
pub type DatabaseId = StableId;
/// Canonical resource identifier.
pub type ResourceId = StableId;
/// Registered surface identifier.
pub type SurfaceId = StableId;

/// Closed permission vocabulary persisted in roles and used by every adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Permission {
    #[serde(rename = "database.access")]
    DatabaseAccess,
    #[serde(rename = "data.read")]
    DataRead,
    #[serde(rename = "data.write")]
    DataWrite,
    #[serde(rename = "procedure.execute")]
    ProcedureExecute,
    #[serde(rename = "schema.index.create")]
    SchemaCreateIndex,
    #[serde(rename = "schema.index.drop")]
    SchemaDropIndex,
    #[serde(rename = "schema.constraint.create")]
    SchemaCreateConstraint,
    #[serde(rename = "schema.constraint.drop")]
    SchemaDropConstraint,
    #[serde(rename = "database.create")]
    DatabaseCreate,
    #[serde(rename = "database.drop")]
    DatabaseDrop,
    #[serde(rename = "database.start-stop")]
    DatabaseStartStop,
    #[serde(rename = "user.create")]
    UserCreate,
    #[serde(rename = "user.drop")]
    UserDrop,
    #[serde(rename = "user.alter")]
    UserAlter,
    #[serde(rename = "role.create")]
    RoleCreate,
    #[serde(rename = "role.drop")]
    RoleDrop,
    #[serde(rename = "role.assign")]
    RoleAssign,
    #[serde(rename = "role.revoke")]
    RoleRevoke,
    #[serde(rename = "privilege.read")]
    PrivilegeRead,
    #[serde(rename = "privilege.assign")]
    PrivilegeAssign,
    #[serde(rename = "privilege.revoke")]
    PrivilegeRevoke,
    #[serde(rename = "server.status.read")]
    ServerStatusRead,
    #[serde(rename = "server.config.read")]
    ServerConfigRead,
    #[serde(rename = "metrics.read")]
    MetricsRead,
    #[serde(rename = "ontology.read")]
    OntologyRead,
    #[serde(rename = "ontology.write")]
    OntologyWrite,
    #[serde(rename = "fulltext.read")]
    FulltextRead,
    #[serde(rename = "fulltext.write")]
    FulltextWrite,
    #[serde(rename = "vector.read")]
    VectorRead,
    #[serde(rename = "vector.write")]
    VectorWrite,
    #[serde(rename = "cluster.read")]
    ClusterRead,
    #[serde(rename = "cluster.manage")]
    ClusterManage,
    #[serde(rename = "computing.execute")]
    ComputingExecute,
    #[serde(rename = "ingest.write")]
    IngestWrite,
    #[serde(rename = "backup.manage")]
    BackupManage,
    #[serde(rename = "audit.read")]
    AuditRead,
    #[serde(rename = "audit.verify")]
    AuditVerify,
    #[serde(rename = "audit.export")]
    AuditExport,
    #[serde(rename = "data-protection.read")]
    DataProtectionRead,
    #[serde(rename = "data-protection.manage")]
    DataProtectionManage,
    #[serde(rename = "internal.replicate")]
    InternalReplicate,
    #[serde(rename = "mcp.invoke")]
    McpInvoke,
}

impl Permission {
    /// Returns the stable serialized permission identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatabaseAccess => "database.access",
            Self::DataRead => "data.read",
            Self::DataWrite => "data.write",
            Self::ProcedureExecute => "procedure.execute",
            Self::SchemaCreateIndex => "schema.index.create",
            Self::SchemaDropIndex => "schema.index.drop",
            Self::SchemaCreateConstraint => "schema.constraint.create",
            Self::SchemaDropConstraint => "schema.constraint.drop",
            Self::DatabaseCreate => "database.create",
            Self::DatabaseDrop => "database.drop",
            Self::DatabaseStartStop => "database.start-stop",
            Self::UserCreate => "user.create",
            Self::UserDrop => "user.drop",
            Self::UserAlter => "user.alter",
            Self::RoleCreate => "role.create",
            Self::RoleDrop => "role.drop",
            Self::RoleAssign => "role.assign",
            Self::RoleRevoke => "role.revoke",
            Self::PrivilegeRead => "privilege.read",
            Self::PrivilegeAssign => "privilege.assign",
            Self::PrivilegeRevoke => "privilege.revoke",
            Self::ServerStatusRead => "server.status.read",
            Self::ServerConfigRead => "server.config.read",
            Self::MetricsRead => "metrics.read",
            Self::OntologyRead => "ontology.read",
            Self::OntologyWrite => "ontology.write",
            Self::FulltextRead => "fulltext.read",
            Self::FulltextWrite => "fulltext.write",
            Self::VectorRead => "vector.read",
            Self::VectorWrite => "vector.write",
            Self::ClusterRead => "cluster.read",
            Self::ClusterManage => "cluster.manage",
            Self::ComputingExecute => "computing.execute",
            Self::IngestWrite => "ingest.write",
            Self::BackupManage => "backup.manage",
            Self::AuditRead => "audit.read",
            Self::AuditVerify => "audit.verify",
            Self::AuditExport => "audit.export",
            Self::DataProtectionRead => "data-protection.read",
            Self::DataProtectionManage => "data-protection.manage",
            Self::InternalReplicate => "internal.replicate",
            Self::McpInvoke => "mcp.invoke",
        }
    }

    /// Resolves the accepted Cypher/admin spelling into the closed vocabulary.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().replace(' ', "_").as_str() {
            "access" | "database.access" => Some(Self::DatabaseAccess),
            "read" | "data.read" => Some(Self::DataRead),
            "write" | "data.write" => Some(Self::DataWrite),
            "execute" | "procedure.execute" => Some(Self::ProcedureExecute),
            "create_index" | "schema.index.create" => Some(Self::SchemaCreateIndex),
            "drop_index" | "schema.index.drop" => Some(Self::SchemaDropIndex),
            "create_constraint" | "schema.constraint.create" => Some(Self::SchemaCreateConstraint),
            "drop_constraint" | "schema.constraint.drop" => Some(Self::SchemaDropConstraint),
            "create_database" | "database.create" => Some(Self::DatabaseCreate),
            "drop_database" | "database.drop" => Some(Self::DatabaseDrop),
            "database.start-stop" => Some(Self::DatabaseStartStop),
            "create_user" | "user.create" => Some(Self::UserCreate),
            "drop_user" | "user.drop" => Some(Self::UserDrop),
            "alter_user" | "user.alter" => Some(Self::UserAlter),
            "create_role" | "role.create" => Some(Self::RoleCreate),
            "drop_role" | "role.drop" => Some(Self::RoleDrop),
            "assign_role" | "role.assign" => Some(Self::RoleAssign),
            "remove_role" | "role.revoke" => Some(Self::RoleRevoke),
            "show_privilege" | "privilege.read" => Some(Self::PrivilegeRead),
            "assign_privilege" | "privilege.assign" => Some(Self::PrivilegeAssign),
            "remove_privilege" | "privilege.revoke" => Some(Self::PrivilegeRevoke),
            "server.status.read" => Some(Self::ServerStatusRead),
            "server.config.read" => Some(Self::ServerConfigRead),
            "metrics.read" => Some(Self::MetricsRead),
            "ontology.read" => Some(Self::OntologyRead),
            "ontology.write" => Some(Self::OntologyWrite),
            "fulltext.read" => Some(Self::FulltextRead),
            "fulltext.write" => Some(Self::FulltextWrite),
            "vector.read" => Some(Self::VectorRead),
            "vector.write" => Some(Self::VectorWrite),
            "cluster.read" => Some(Self::ClusterRead),
            "cluster.manage" => Some(Self::ClusterManage),
            "computing.execute" => Some(Self::ComputingExecute),
            "ingest.write" => Some(Self::IngestWrite),
            "backup.manage" => Some(Self::BackupManage),
            "audit.read" => Some(Self::AuditRead),
            "audit.verify" => Some(Self::AuditVerify),
            "audit.export" => Some(Self::AuditExport),
            "data-protection.read" => Some(Self::DataProtectionRead),
            "data-protection.manage" => Some(Self::DataProtectionManage),
            "internal.replicate" => Some(Self::InternalReplicate),
            "mcp.invoke" => Some(Self::McpInvoke),
            _ => None,
        }
    }
}

impl std::fmt::Display for Permission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Closed principal kinds. A credential cannot silently change kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrincipalKind {
    User,
    ApiKeyService,
    McpService,
    OperatorWorkload,
    ClusterPeer,
    LocalTestAnonymous,
}

/// Compares credential bytes without data-dependent early exit.
pub fn constant_time_equal(expected: &[u8], candidate: &[u8]) -> bool {
    let mut difference = expected.len() ^ candidate.len();
    let length = expected.len().max(candidate.len());
    for index in 0..length {
        let left = expected.get(index).copied().unwrap_or(0);
        let right = candidate.get(index).copied().unwrap_or(0);
        difference |= usize::from(left ^ right);
    }
    difference == 0
}

/// Current canonical principal lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrincipalStatus {
    Active,
    Suspended,
    BootstrapPending,
    Deleted,
}

/// Authentication contract used to resolve a surface caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticationClass {
    PublicException,
    HttpCredential,
    UserCredential,
    ApiKey,
    McpGatewayToken,
    OperationalCredential,
    ClusterCredential,
    LocalTestOnly,
}

/// Canonical principal loaded from current persisted security state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: PrincipalId,
    pub kind: PrincipalKind,
    pub status: PrincipalStatus,
    pub tenant_id: TenantId,
    pub security_generation: u64,
}

/// Resource classes that may be protected by scoped grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    System,
    Server,
    Tenant,
    Database,
    Transaction,
    Schema,
    Ontology,
    FulltextIndex,
    VectorIndex,
    Cluster,
    ClusterNode,
    ComputingJob,
    McpResource,
}

/// Canonical resource resolved from trusted runtime state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: ResourceKind,
    pub id: ResourceId,
    pub tenant_id: TenantId,
    pub database_id: Option<DatabaseId>,
}

/// Hierarchical scope encoded in persisted grants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GrantScope {
    System,
    Tenant {
        tenant_id: TenantId,
    },
    Database {
        tenant_id: TenantId,
        database_id: DatabaseId,
    },
    Resource {
        tenant_id: TenantId,
        database_id: Option<DatabaseId>,
        resource_kind: ResourceKind,
        resource_id: ResourceId,
    },
}

impl GrantScope {
    fn covers(&self, resource: &Resource) -> bool {
        match self {
            Self::System => true,
            Self::Tenant { tenant_id } => tenant_id == &resource.tenant_id,
            Self::Database {
                tenant_id,
                database_id,
            } => {
                tenant_id == &resource.tenant_id
                    && resource.database_id.as_ref() == Some(database_id)
            }
            Self::Resource {
                tenant_id,
                database_id,
                resource_kind,
                resource_id,
            } => {
                tenant_id == &resource.tenant_id
                    && database_id == &resource.database_id
                    && resource_kind == &resource.kind
                    && resource_id == &resource.id
            }
        }
    }
}

/// Explicit grant effect. Deny wins over allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GrantEffect {
    Allow,
    Deny,
}

/// One typed permission at one canonical scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScopedGrant {
    pub permission: Permission,
    pub scope: GrantScope,
    pub effect: GrantEffect,
}

/// Canonical public authorization failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublicError {
    AuthenticationFailed,
    TokenExpired,
    PermissionDenied,
    PrincipalInactive,
    ScopeDenied,
    PolicyInvariant,
}

impl PublicError {
    /// Returns the repository-wide stable error code.
    pub fn code(self) -> String {
        match self {
            Self::AuthenticationFailed => codes::server::AUTH_FAILED,
            Self::TokenExpired => codes::server::TOKEN_EXPIRED,
            Self::PermissionDenied => codes::server::PERMISSION_DENIED,
            Self::PrincipalInactive => codes::server::PRINCIPAL_INACTIVE,
            Self::ScopeDenied => codes::server::SCOPE_DENIED,
            Self::PolicyInvariant => codes::server::AUTHORIZATION_INVARIANT,
        }
        .full_code()
    }
}

/// Internal, redacted decision reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DenyReason {
    AuthenticationRequired,
    PrincipalInactive,
    PrincipalGenerationMismatch,
    TenantMismatch,
    ExplicitDeny,
    PermissionMissing,
    PolicyInvariant,
}

/// One authorization request after authentication and resource resolution.
#[derive(Debug, Clone)]
pub struct AuthorizationRequest<'a> {
    pub action: &'a ActionId,
    pub permission: Permission,
    pub principal: Option<&'a Principal>,
    pub resource: &'a Resource,
    pub grants: &'a [ScopedGrant],
    pub current_security_generation: u64,
    pub audit_class: AuditClass,
    pub public_exception: bool,
}

/// Canonical decision shared by all protocol adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "kebab-case")]
pub enum Decision {
    Allow {
        audit_class: AuditClass,
    },
    Deny {
        reason: DenyReason,
        error: PublicError,
        audit_class: AuditClass,
    },
}

/// Redacted event emitted for one canonical decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvent {
    pub action: ActionId,
    pub principal_id: Option<PrincipalId>,
    pub principal_kind: Option<PrincipalKind>,
    pub resource_kind: ResourceKind,
    pub resource_id: ResourceId,
    pub decision: Decision,
    pub audit_class: AuditClass,
    pub correlation_id: Option<String>,
}

impl Decision {
    /// Reports whether side effects may proceed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Evaluates one canonical tuple. Missing state and unknown policy always deny.
pub fn authorize(request: &AuthorizationRequest<'_>) -> Decision {
    if request.public_exception {
        return Decision::Allow {
            audit_class: AuditClass::PublicException,
        };
    }

    let Some(principal) = request.principal else {
        return deny(
            DenyReason::AuthenticationRequired,
            PublicError::AuthenticationFailed,
            request.audit_class,
        );
    };

    if principal.status != PrincipalStatus::Active {
        return deny(
            DenyReason::PrincipalInactive,
            PublicError::PrincipalInactive,
            request.audit_class,
        );
    }
    if principal.security_generation != request.current_security_generation {
        return deny(
            DenyReason::PrincipalGenerationMismatch,
            PublicError::PrincipalInactive,
            request.audit_class,
        );
    }
    if principal.kind != PrincipalKind::ClusterPeer
        && principal.tenant_id != request.resource.tenant_id
    {
        return deny(
            DenyReason::TenantMismatch,
            PublicError::ScopeDenied,
            request.audit_class,
        );
    }

    let relevant = request.grants.iter().filter(|grant| {
        grant.permission == request.permission && grant.scope.covers(request.resource)
    });
    let mut allowed = false;
    for grant in relevant {
        match grant.effect {
            GrantEffect::Deny => {
                return deny(
                    DenyReason::ExplicitDeny,
                    PublicError::PermissionDenied,
                    request.audit_class,
                );
            }
            GrantEffect::Allow => allowed = true,
        }
    }
    if allowed {
        Decision::Allow {
            audit_class: request.audit_class,
        }
    } else {
        deny(
            DenyReason::PermissionMissing,
            PublicError::PermissionDenied,
            request.audit_class,
        )
    }
}

/// Evaluates and constructs the single redacted event for the decision.
pub fn authorize_with_event(
    request: &AuthorizationRequest<'_>,
    correlation_id: Option<String>,
) -> (Decision, DecisionEvent) {
    let decision = authorize(request);
    let event = DecisionEvent {
        action: request.action.clone(),
        principal_id: request.principal.map(|principal| principal.id.clone()),
        principal_kind: request.principal.map(|principal| principal.kind),
        resource_kind: request.resource.kind,
        resource_id: request.resource.id.clone(),
        audit_class: match &decision {
            Decision::Allow { audit_class } | Decision::Deny { audit_class, .. } => *audit_class,
        },
        decision: decision.clone(),
        correlation_id,
    };
    (decision, event)
}

fn deny(reason: DenyReason, error: PublicError, audit_class: AuditClass) -> Decision {
    Decision::Deny {
        reason,
        error,
        audit_class,
    }
}

/// Protocol family containing a registered surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Http,
    Bolt,
    Grpc,
    Mcp,
    Cli,
    Operator,
    Cypher,
}

/// Whether a surface is externally reachable or operationally restricted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Exposure {
    Public,
    Authenticated,
    Operational,
    ClusterInternal,
    Local,
}

/// Actual selector used by a protocol registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SurfaceSelector {
    Http {
        method: String,
        path: String,
    },
    Bolt {
        message: String,
    },
    Grpc {
        service: String,
        method: String,
    },
    Mcp {
        registry: String,
        name: String,
    },
    Cli {
        command: String,
    },
    Operator {
        api_group: String,
        resource: String,
        verb: String,
    },
    Cypher {
        statement: String,
    },
}

/// Supported runtime condition for a registered descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SurfaceCondition {
    Always,
    Base,
    Ha,
    Gx,
    Clustered,
    GxClustered,
}

/// Durable journal policy attached to every registered security surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditJournalPolicy {
    /// High-frequency liveness or replication telemetry is not a security audit event.
    TelemetryOnly,
    /// The receiving node records the decision in its durable node-local journal.
    NodeLocalDecision,
}

/// Whether the registered action can change persisted product state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditStatePolicy {
    ReadOnly,
    StateChanging,
}

/// Behavior when the configured durable audit policy cannot be satisfied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditFailurePolicy {
    NotApplicableTelemetry,
    FailClosed,
}

/// Only explicitly allowlisted identifiers and state digests may be persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditRedactionRule {
    PublicMetadataOnly,
    CanonicalIdentifiersAndStateDigests,
}

/// Auditable exception that permits an unauthenticated public call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicException {
    pub owner: String,
    pub reason: String,
    pub tests: BTreeSet<String>,
}

/// Machine-readable description used as the registration input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceDescriptor {
    pub id: SurfaceId,
    pub action: ActionId,
    pub protocol: Protocol,
    pub exposure: Exposure,
    pub selector: SurfaceSelector,
    pub authentication: AuthenticationClass,
    pub principal_kinds: BTreeSet<PrincipalKind>,
    pub resource_kind: ResourceKind,
    pub resource_resolver: StableId,
    pub permission: Permission,
    pub audit_class: AuditClass,
    pub audit_journal: AuditJournalPolicy,
    pub audit_state: AuditStatePolicy,
    pub audit_failure: AuditFailurePolicy,
    pub audit_redaction: AuditRedactionRule,
    pub condition: SurfaceCondition,
    pub public_exception: Option<PublicException>,
    pub delegates_to: Option<ActionId>,
    pub threat_ids: BTreeSet<StableId>,
    pub test_ids: BTreeSet<StableId>,
}

/// Validated deterministic inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceInventory {
    pub schema_version: u32,
    pub descriptors: Vec<SurfaceDescriptor>,
}

impl SurfaceInventory {
    /// Sorts and validates registered descriptors.
    pub fn new(mut descriptors: Vec<SurfaceDescriptor>) -> Result<Self, AuthorizationError> {
        descriptors.sort_by(|left, right| left.id.cmp(&right.id));
        let inventory = Self {
            schema_version: 2,
            descriptors,
        };
        inventory.validate()?;
        Ok(inventory)
    }

    /// Verifies uniqueness, policy completeness, delegate targets, and public exceptions.
    pub fn validate(&self) -> Result<(), AuthorizationError> {
        let mut ids = BTreeSet::new();
        let mut selectors = BTreeMap::new();
        let action_ids = self
            .descriptors
            .iter()
            .map(|descriptor| descriptor.action.clone())
            .collect::<BTreeSet<_>>();

        for descriptor in &self.descriptors {
            if !ids.insert(descriptor.id.clone()) {
                return Err(AuthorizationError::DuplicateSurfaceId(
                    descriptor.id.clone(),
                ));
            }
            if let Some(first) = selectors.insert(
                (descriptor.protocol, descriptor.selector.clone()),
                descriptor.id.clone(),
            ) {
                return Err(AuthorizationError::DuplicateSelector {
                    first,
                    second: descriptor.id.clone(),
                });
            }
            if descriptor.principal_kinds.is_empty()
                && descriptor.public_exception.is_none()
                && descriptor.exposure != Exposure::Local
            {
                return Err(AuthorizationError::MissingPrincipalKinds(
                    descriptor.id.clone(),
                ));
            }
            if descriptor.exposure == Exposure::Public {
                let Some(public_exception) = &descriptor.public_exception else {
                    return Err(AuthorizationError::MissingPublicException(
                        descriptor.id.clone(),
                    ));
                };
                if public_exception.owner.trim().is_empty()
                    || public_exception.reason.trim().is_empty()
                    || public_exception.tests.is_empty()
                {
                    return Err(AuthorizationError::IncompletePublicException(
                        descriptor.id.clone(),
                    ));
                }
            } else if descriptor.public_exception.is_some() {
                return Err(AuthorizationError::UnexpectedPublicException(
                    descriptor.id.clone(),
                ));
            }
            if descriptor.threat_ids.is_empty() || descriptor.test_ids.is_empty() {
                return Err(AuthorizationError::MissingTraceability(
                    descriptor.id.clone(),
                ));
            }
            let audit_policy_is_valid = match descriptor.audit_journal {
                AuditJournalPolicy::TelemetryOnly => {
                    descriptor.audit_state == AuditStatePolicy::ReadOnly
                        && descriptor.audit_failure == AuditFailurePolicy::NotApplicableTelemetry
                        && descriptor.audit_redaction == AuditRedactionRule::PublicMetadataOnly
                }
                AuditJournalPolicy::NodeLocalDecision => {
                    descriptor.audit_failure == AuditFailurePolicy::FailClosed
                        && descriptor.audit_redaction
                            == AuditRedactionRule::CanonicalIdentifiersAndStateDigests
                }
            };
            if !audit_policy_is_valid {
                return Err(AuthorizationError::InvalidAuditPolicy(
                    descriptor.id.clone(),
                ));
            }
            if let Some(delegate) = &descriptor.delegates_to
                && !action_ids.contains(delegate)
            {
                return Err(AuthorizationError::OrphanDelegate {
                    surface: descriptor.id.clone(),
                    action: delegate.clone(),
                });
            }
        }
        Ok(())
    }

    /// Returns canonical pretty JSON in stable descriptor order.
    pub fn to_canonical_json(&self) -> Result<String, AuthorizationError> {
        serde_json::to_string_pretty(self).map_err(AuthorizationError::Serialize)
    }

    /// Returns a SHA-256 digest of canonical compact JSON.
    pub fn digest(&self) -> Result<String, AuthorizationError> {
        let bytes = serde_json::to_vec(self).map_err(AuthorizationError::Serialize)?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

/// Construction and inventory validation errors.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizationError {
    #[error("invalid stable identifier: {0}")]
    InvalidStableId(String),
    #[error("duplicate surface identifier: {0}")]
    DuplicateSurfaceId(SurfaceId),
    #[error("surface selectors {first} and {second} are identical")]
    DuplicateSelector { first: SurfaceId, second: SurfaceId },
    #[error("surface {0} has no accepted principal kind")]
    MissingPrincipalKinds(SurfaceId),
    #[error("public surface {0} has no public exception")]
    MissingPublicException(SurfaceId),
    #[error("public surface {0} has an incomplete exception")]
    IncompletePublicException(SurfaceId),
    #[error("non-public surface {0} has a public exception")]
    UnexpectedPublicException(SurfaceId),
    #[error("surface {0} is missing threat or test traceability")]
    MissingTraceability(SurfaceId),
    #[error("surface {0} has an inconsistent durable audit policy")]
    InvalidAuditPolicy(SurfaceId),
    #[error("surface {surface} delegates to unknown action {action}")]
    OrphanDelegate {
        surface: SurfaceId,
        action: ActionId,
    },
    #[error("failed to serialize surface inventory: {0}")]
    Serialize(serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: &str) -> Result<StableId, AuthorizationError> {
        StableId::new(value)
    }

    fn principal(
        tenant: &str,
        status: PrincipalStatus,
        generation: u64,
    ) -> Result<Principal, AuthorizationError> {
        Ok(Principal {
            id: id("user.alice")?,
            kind: PrincipalKind::User,
            status,
            tenant_id: id(tenant)?,
            security_generation: generation,
        })
    }

    fn resource(tenant: &str, database: &str) -> Result<Resource, AuthorizationError> {
        Ok(Resource {
            kind: ResourceKind::Database,
            id: id("database.graph")?,
            tenant_id: id(tenant)?,
            database_id: Some(id(database)?),
        })
    }

    fn grant(
        permission: Permission,
        tenant: &str,
        database: &str,
        effect: GrantEffect,
    ) -> Result<ScopedGrant, AuthorizationError> {
        Ok(ScopedGrant {
            permission,
            scope: GrantScope::Database {
                tenant_id: id(tenant)?,
                database_id: id(database)?,
            },
            effect,
        })
    }

    #[test]
    fn default_deny_and_exact_scoped_allow() -> Result<(), AuthorizationError> {
        let permission = Permission::DataRead;
        let action = id("graph.read")?;
        let user = principal("tenant.a", PrincipalStatus::Active, 7)?;
        let graph = resource("tenant.a", "database.a")?;
        let allow = grant(permission, "tenant.a", "database.a", GrantEffect::Allow)?;
        let request = AuthorizationRequest {
            action: &action,
            permission,
            principal: Some(&user),
            resource: &graph,
            grants: std::slice::from_ref(&allow),
            current_security_generation: 7,
            audit_class: AuditClass::DataRead,
            public_exception: false,
        };

        assert!(authorize(&request).is_allowed());
        let no_grants = AuthorizationRequest {
            grants: &[],
            ..request
        };
        assert_eq!(
            authorize(&no_grants),
            Decision::Deny {
                reason: DenyReason::PermissionMissing,
                error: PublicError::PermissionDenied,
                audit_class: AuditClass::DataRead,
            }
        );
        Ok(())
    }

    #[test]
    fn suspended_stale_and_cross_tenant_principals_are_denied() -> Result<(), AuthorizationError> {
        let permission = Permission::DataRead;
        let action = id("graph.read")?;
        let graph = resource("tenant.a", "database.a")?;
        let allow = grant(permission, "tenant.a", "database.a", GrantEffect::Allow)?;

        for (user, expected_reason, expected_error) in [
            (
                principal("tenant.a", PrincipalStatus::Suspended, 7)?,
                DenyReason::PrincipalInactive,
                PublicError::PrincipalInactive,
            ),
            (
                principal("tenant.a", PrincipalStatus::Active, 6)?,
                DenyReason::PrincipalGenerationMismatch,
                PublicError::PrincipalInactive,
            ),
            (
                principal("tenant.b", PrincipalStatus::Active, 7)?,
                DenyReason::TenantMismatch,
                PublicError::ScopeDenied,
            ),
        ] {
            let request = AuthorizationRequest {
                action: &action,
                permission,
                principal: Some(&user),
                resource: &graph,
                grants: std::slice::from_ref(&allow),
                current_security_generation: 7,
                audit_class: AuditClass::DataRead,
                public_exception: false,
            };
            assert_eq!(
                authorize(&request),
                Decision::Deny {
                    reason: expected_reason,
                    error: expected_error,
                    audit_class: AuditClass::DataRead,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn explicit_deny_wins_and_public_exception_is_audited() -> Result<(), AuthorizationError> {
        let permission = Permission::DataWrite;
        let action = id("graph.write")?;
        let user = principal("tenant.a", PrincipalStatus::Active, 7)?;
        let graph = resource("tenant.a", "database.a")?;
        let grants = [
            grant(permission, "tenant.a", "database.a", GrantEffect::Allow)?,
            grant(permission, "tenant.a", "database.a", GrantEffect::Deny)?,
        ];
        let request = AuthorizationRequest {
            action: &action,
            permission,
            principal: Some(&user),
            resource: &graph,
            grants: &grants,
            current_security_generation: 7,
            audit_class: AuditClass::DataMutation,
            public_exception: false,
        };
        assert_eq!(
            authorize(&request),
            Decision::Deny {
                reason: DenyReason::ExplicitDeny,
                error: PublicError::PermissionDenied,
                audit_class: AuditClass::DataMutation,
            }
        );

        let public = AuthorizationRequest {
            principal: None,
            grants: &[],
            public_exception: true,
            ..request
        };
        assert_eq!(
            authorize(&public),
            Decision::Allow {
                audit_class: AuditClass::PublicException,
            }
        );
        Ok(())
    }

    fn descriptor(
        surface: &str,
        action: &str,
        selector: SurfaceSelector,
    ) -> Result<SurfaceDescriptor, AuthorizationError> {
        Ok(SurfaceDescriptor {
            id: id(surface)?,
            action: id(action)?,
            protocol: Protocol::Http,
            exposure: Exposure::Authenticated,
            selector,
            authentication: AuthenticationClass::UserCredential,
            principal_kinds: BTreeSet::from([PrincipalKind::User]),
            resource_kind: ResourceKind::Database,
            resource_resolver: id("resolver.database")?,
            permission: Permission::DataRead,
            audit_class: AuditClass::DataRead,
            audit_journal: AuditJournalPolicy::NodeLocalDecision,
            audit_state: AuditStatePolicy::ReadOnly,
            audit_failure: AuditFailurePolicy::FailClosed,
            audit_redaction: AuditRedactionRule::CanonicalIdentifiersAndStateDigests,
            condition: SurfaceCondition::Always,
            public_exception: None,
            delegates_to: None,
            threat_ids: BTreeSet::from([id("threat.authz-bypass")?]),
            test_ids: BTreeSet::from([id("test.http.read")?]),
        })
    }

    #[test]
    fn inventory_is_deterministic_and_rejects_duplicate_selectors() -> Result<(), AuthorizationError>
    {
        let first = descriptor(
            "http.graph.read",
            "graph.read",
            SurfaceSelector::Http {
                method: "POST".to_string(),
                path: "/db/{database}/query".to_string(),
            },
        )?;
        let second = descriptor(
            "http.graph.explain",
            "graph.explain",
            SurfaceSelector::Http {
                method: "POST".to_string(),
                path: "/db/{database}/explain".to_string(),
            },
        )?;
        let left = SurfaceInventory::new(vec![second.clone(), first.clone()])?;
        let right = SurfaceInventory::new(vec![first.clone(), second.clone()])?;
        assert_eq!(left.digest()?, right.digest()?);
        assert_eq!(left.to_canonical_json()?, right.to_canonical_json()?);

        let duplicate = SurfaceDescriptor {
            id: id("http.graph.read-copy")?,
            action: id("graph.read-copy")?,
            selector: first.selector.clone(),
            ..second
        };
        assert!(matches!(
            SurfaceInventory::new(vec![first, duplicate]),
            Err(AuthorizationError::DuplicateSelector { .. })
        ));
        Ok(())
    }

    #[test]
    fn stable_error_codes_match_repository_contract() {
        assert_eq!(PublicError::AuthenticationFailed.code(), "SV-AUTH-001");
        assert_eq!(PublicError::TokenExpired.code(), "SV-AUTH-002");
        assert_eq!(PublicError::PermissionDenied.code(), "SV-AUTH-003");
        assert_eq!(PublicError::PrincipalInactive.code(), "SV-AUTH-004");
        assert_eq!(PublicError::ScopeDenied.code(), "SV-AUTH-005");
        assert_eq!(PublicError::PolicyInvariant.code(), "SV-AUTH-006");
    }
}
