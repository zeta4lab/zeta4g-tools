//! Canonical TLS, trust and workload identity primitives.
//!
//! This crate owns transport policy and cryptographic material loading. Protocol
//! adapters consume validated rustls configurations and projected workload
//! identities instead of implementing their own certificate verification.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;
use zeta4g_common::codes;

const MAX_CERTIFICATE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 128 * 1024;
const MAX_TRUST_FILE_BYTES: u64 = 4 * 1024 * 1024;
const WORKLOAD_PATH_PREFIX: &str = "/zeta4g";

pub const ROTATION_OBSERVATION_INTERVAL: Duration = Duration::from_secs(60);
pub const MAXIMUM_CONNECTION_AGE: Duration = Duration::from_secs(300);

static TLS_SIGNER_PROVIDERS: OnceLock<
    RwLock<HashMap<String, Arc<dyn TlsSignerProvider + Send + Sync>>>,
> = OnceLock::new();

/// Non-exportable signing-key provider for a registered `kms:<scheme>:...`
/// reference. Implementations return a rustls signing key, never private bytes.
pub trait TlsSignerProvider: std::fmt::Debug {
    fn load_signing_key(&self, reference: &str) -> Result<Arc<dyn SigningKey>, TransportError>;
}

/// Registers one immutable KMS signer scheme for this process.
pub fn register_tls_signer_provider(
    scheme: &str,
    provider: Arc<dyn TlsSignerProvider + Send + Sync>,
) -> Result<(), TransportError> {
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(TransportError::configuration(
            "KMS signer scheme must use lowercase ASCII letters, digits or hyphens",
        ));
    }
    let providers = TLS_SIGNER_PROVIDERS.get_or_init(|| RwLock::new(HashMap::new()));
    let mut providers = providers
        .write()
        .map_err(|_| TransportError::configuration("KMS signer registry is unavailable"))?;
    if providers.contains_key(scheme) {
        return Err(TransportError::configuration(
            "KMS signer scheme is already registered",
        ));
    }
    providers.insert(scheme.to_string(), provider);
    Ok(())
}

/// Monotonic, complete transport generation.
#[derive(Debug)]
pub struct TransportGeneration<T> {
    id: u64,
    value: Arc<T>,
}

impl<T> TransportGeneration<T> {
    pub fn new(id: u64, value: T) -> Result<Self, TransportError> {
        if id == 0 {
            return Err(TransportError::generation(
                "transport generation must be positive",
            ));
        }
        Ok(Self {
            id,
            value: Arc::new(value),
        })
    }

    pub fn from_nonzero(id: NonZeroU64, value: T) -> Self {
        Self {
            id: id.get(),
            value: Arc::new(value),
        }
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn value(&self) -> Arc<T> {
        self.value.clone()
    }
}

/// Atomic generation store. Callers fully validate a candidate before install.
pub struct TransportGenerationStore<T> {
    current: RwLock<TransportGeneration<T>>,
}

impl<T> TransportGenerationStore<T> {
    pub fn new(initial: TransportGeneration<T>) -> Self {
        Self {
            current: RwLock::new(initial),
        }
    }

    pub fn current(&self) -> Result<(u64, Arc<T>), TransportError> {
        let current = self
            .current
            .read()
            .map_err(|_| TransportError::generation("transport generation lock is unavailable"))?;
        Ok((current.id(), current.value()))
    }

    pub fn install(&self, candidate: TransportGeneration<T>) -> Result<(), TransportError> {
        let mut current = self
            .current
            .write()
            .map_err(|_| TransportError::generation("transport generation lock is unavailable"))?;
        if candidate.id() <= current.id() {
            return Err(TransportError::generation(
                "transport generation rollback or replay was rejected",
            ));
        }
        *current = candidate;
        Ok(())
    }
}

/// Safe order for a private trust-root rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRotationPhase {
    /// One active root and leaves issued by that root.
    Stable,
    /// The old and next root are trusted while leaves still use the old root.
    TrustOverlap,
    /// Both roots are trusted and all observed leaves use the next root.
    LeafReissued,
}

/// Non-secret evidence used to advance one trust-root rotation generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustRotationCandidate {
    pub generation: u64,
    pub accepts_previous_root: bool,
    pub accepts_next_root: bool,
    pub leaf_signed_by_next_root: bool,
    pub observed_for: Duration,
    pub ready_voters: usize,
    pub total_voters: usize,
}

/// Validate overlap → leaf → contraction ordering without exposing root digests.
pub fn validate_trust_rotation_transition(
    active_generation: u64,
    phase: TrustRotationPhase,
    candidate: TrustRotationCandidate,
) -> Result<TrustRotationPhase, TransportError> {
    if candidate.generation <= active_generation {
        return Err(TransportError::generation(
            "transport generation rollback or replay was rejected",
        ));
    }
    if candidate.observed_for < ROTATION_OBSERVATION_INTERVAL {
        return Err(TransportError::rotation_incomplete(
            "transport generation has not completed its observation interval",
        ));
    }
    let quorum = candidate.total_voters / 2 + 1;
    if candidate.total_voters == 0 || candidate.ready_voters < quorum {
        return Err(TransportError::rotation_incomplete(
            "transport rotation would not preserve a ready voter quorum",
        ));
    }

    match (
        phase,
        candidate.accepts_previous_root,
        candidate.accepts_next_root,
        candidate.leaf_signed_by_next_root,
    ) {
        (TrustRotationPhase::Stable, true, true, false) => Ok(TrustRotationPhase::TrustOverlap),
        (TrustRotationPhase::TrustOverlap, true, true, true) => {
            Ok(TrustRotationPhase::LeafReissued)
        }
        (TrustRotationPhase::LeafReissued, false, true, true) => Ok(TrustRotationPhase::Stable),
        _ => Err(TransportError::generation(
            "trust rotation must expand trust, reissue leaves, then contract trust",
        )),
    }
}

/// Runtime transport mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    /// TLS is required on every product endpoint.
    #[default]
    ProductionTls,
    /// Explicit numeric-loopback-only plaintext used by local tests.
    LocalTestPlaintext,
}

impl FromStr for TransportMode {
    type Err = TransportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "production-tls" => Ok(Self::ProductionTls),
            "local-test-plaintext" => Ok(Self::LocalTestPlaintext),
            _ => Err(TransportError::configuration(
                "transport mode must be production-tls or local-test-plaintext",
            )),
        }
    }
}

/// Product endpoint classes with distinct ALPN and client-auth policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointClass {
    PublicHttp,
    Bolt,
    PublicGrpc,
    Raft,
    McpHttp,
}

/// Certificate profile expected at a transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificatePurpose {
    PublicServer,
    ClusterPeer,
    OperatorWorkload,
    IngestWorkload,
    McpWorkload,
}

/// Closed workload kinds encoded in the URI SAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadKind {
    ClusterPeer,
    Operator,
    Ingest,
    Mcp,
}

#[derive(Debug, Clone, Copy)]
pub struct ExpectedWorkloadBinding<'a> {
    pub trust_domain: &'a str,
    pub cluster_id: &'a str,
    pub kind: WorkloadKind,
    pub subject: Option<&'a str>,
}

impl WorkloadKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClusterPeer => "cluster-peer",
            Self::Operator => "operator",
            Self::Ingest => "ingest",
            Self::Mcp => "mcp",
        }
    }
}

impl FromStr for WorkloadKind {
    type Err = TransportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "cluster-peer" => Ok(Self::ClusterPeer),
            "operator" => Ok(Self::Operator),
            "ingest" => Ok(Self::Ingest),
            "mcp" => Ok(Self::Mcp),
            _ => Err(TransportError::identity(
                "workload certificate has an unsupported identity kind",
            )),
        }
    }
}

/// Canonical workload identity projected from one verified URI SAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadId {
    trust_domain: String,
    cluster_id: String,
    kind: WorkloadKind,
    subject: String,
}

impl WorkloadId {
    pub fn parse(uri: &str) -> Result<Self, TransportError> {
        let url = url::Url::parse(uri)
            .map_err(|_| TransportError::identity("workload URI SAN is malformed"))?;
        if url.scheme() != "spiffe" {
            return Err(TransportError::identity(
                "workload URI SAN must use the spiffe scheme",
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(TransportError::identity(
                "workload URI SAN cannot contain query or fragment components",
            ));
        }
        let trust_domain = url
            .host_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| TransportError::identity("workload trust domain is missing"))?;
        let segments = url
            .path_segments()
            .map(|values| values.filter(|value| !value.is_empty()).collect::<Vec<_>>())
            .ok_or_else(|| TransportError::identity("workload URI SAN path is missing"))?;
        let [prefix, cluster_id, kind, subject] = segments.as_slice() else {
            return Err(TransportError::identity(
                "workload URI SAN must identify cluster, kind and subject",
            ));
        };
        if *prefix != WORKLOAD_PATH_PREFIX.trim_start_matches('/') {
            return Err(TransportError::identity(
                "workload URI SAN is outside the Zeta4G identity namespace",
            ));
        }
        validate_identity_component(cluster_id)?;
        validate_identity_component(subject)?;
        Ok(Self {
            trust_domain: trust_domain.to_string(),
            cluster_id: (*cluster_id).to_string(),
            kind: WorkloadKind::from_str(kind)?,
            subject: (*subject).to_string(),
        })
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    pub const fn kind(&self) -> WorkloadKind {
        self.kind
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Stable opaque principal ID; certificate fields are never exposed.
    pub fn opaque_principal_id(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(b"zeta4g-workload-principal-v1");
        digest.update([0]);
        digest.update(self.trust_domain.as_bytes());
        digest.update([0]);
        digest.update(self.cluster_id.as_bytes());
        digest.update([0]);
        digest.update(self.kind.as_str().as_bytes());
        digest.update([0]);
        digest.update(self.subject.as_bytes());
        format!("workload.{}", hex::encode(&digest.finalize()[..16]))
    }

    pub fn ensure_expected(
        &self,
        trust_domain: &str,
        cluster_id: &str,
        kind: WorkloadKind,
        subject: Option<&str>,
    ) -> Result<(), TransportError> {
        if self.trust_domain != trust_domain
            || self.cluster_id != cluster_id
            || self.kind != kind
            || subject.is_some_and(|expected| self.subject != expected)
        {
            return Err(TransportError::identity(
                "workload certificate identity does not match the endpoint policy",
            ));
        }
        Ok(())
    }
}

fn validate_identity_component(value: &str) -> Result<(), TransportError> {
    if value.is_empty()
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(TransportError::identity(
            "workload identity component contains unsupported characters",
        ));
    }
    Ok(())
}

/// Reference to public certificate or trust material.
#[derive(Clone, PartialEq, Eq)]
pub enum MaterialRef {
    File(PathBuf),
    KubernetesProjected(PathBuf),
}

impl std::fmt::Debug for MaterialRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(_) => formatter.write_str("MaterialRef::File([REDACTED])"),
            Self::KubernetesProjected(_) => {
                formatter.write_str("MaterialRef::KubernetesProjected([REDACTED])")
            }
        }
    }
}

impl FromStr for MaterialRef {
    type Err = TransportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(path) = value.strip_prefix("file:") {
            return non_empty_path(path).map(Self::File);
        }
        if let Some(path) = value.strip_prefix("k8s-projected:") {
            return non_empty_path(path).map(Self::KubernetesProjected);
        }
        Err(TransportError::configuration(
            "material reference must use file: or k8s-projected:",
        ))
    }
}

/// Reference to private signing material.
#[derive(Clone, PartialEq, Eq)]
pub enum KeyMaterialRef {
    File(PathBuf),
    KubernetesProjected(PathBuf),
    Kms(String),
}

impl std::fmt::Debug for KeyMaterialRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(_) => formatter.write_str("KeyMaterialRef::File([REDACTED])"),
            Self::KubernetesProjected(_) => {
                formatter.write_str("KeyMaterialRef::KubernetesProjected([REDACTED])")
            }
            Self::Kms(_) => formatter.write_str("KeyMaterialRef::Kms([REDACTED])"),
        }
    }
}

impl FromStr for KeyMaterialRef {
    type Err = TransportError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(path) = value.strip_prefix("file:") {
            return non_empty_path(path).map(Self::File);
        }
        if let Some(path) = value.strip_prefix("k8s-projected:") {
            return non_empty_path(path).map(Self::KubernetesProjected);
        }
        if let Some(reference) = value.strip_prefix("kms:") {
            if reference.is_empty() {
                return Err(TransportError::configuration(
                    "KMS signer reference cannot be empty",
                ));
            }
            return Ok(Self::Kms(reference.to_string()));
        }
        Err(TransportError::configuration(
            "key reference must use file:, k8s-projected: or kms:",
        ))
    }
}

fn non_empty_path(value: &str) -> Result<PathBuf, TransportError> {
    if value.is_empty() {
        Err(TransportError::configuration(
            "transport material path cannot be empty",
        ))
    } else {
        Ok(PathBuf::from(value))
    }
}

/// A certificate chain and private-key reference.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityRef {
    pub certificate_chain: MaterialRef,
    pub private_key: KeyMaterialRef,
}

impl std::fmt::Debug for IdentityRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityRef")
            .field("certificate_chain", &"[REDACTED REFERENCE]")
            .field("private_key", &"[REDACTED REFERENCE]")
            .finish()
    }
}

/// Root and CRL references.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustRef {
    pub roots: MaterialRef,
    pub crls: MaterialRef,
}

impl std::fmt::Debug for TrustRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrustRef")
            .field("roots", &"[REDACTED REFERENCE]")
            .field("crls", &"[REDACTED REFERENCE]")
            .finish()
    }
}

/// Loaded identity. Debug output deliberately contains no material.
pub struct IdentityMaterial {
    certificates: Vec<CertificateDer<'static>>,
    signing_key: IdentitySigningKey,
}

enum IdentitySigningKey {
    Local(PrivateKeyDer<'static>),
    External(Arc<dyn SigningKey>),
}

impl std::fmt::Debug for IdentityMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityMaterial")
            .field("certificates", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl IdentityMaterial {
    /// Parses an in-memory identity supplied by a secret provider.
    ///
    /// Provider adapters use this path so secret bytes never need to be copied
    /// into argv, environment variables, or a temporary file.
    pub fn from_pem(
        certificate_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
    ) -> Result<Self, TransportError> {
        let private_key = parse_private_key(private_key_pem)?;
        parse_identity(certificate_pem, IdentitySigningKey::Local(private_key))
    }

    pub fn certificates(&self) -> &[CertificateDer<'static>] {
        &self.certificates
    }

    fn into_certified_key(
        self,
        provider: &rustls::crypto::CryptoProvider,
    ) -> Result<CertifiedKey, TransportError> {
        let certified_key = match self.signing_key {
            IdentitySigningKey::Local(private_key) => {
                CertifiedKey::from_der(self.certificates, private_key, provider)
            }
            IdentitySigningKey::External(signing_key) => {
                let certified_key = CertifiedKey::new(self.certificates, signing_key);
                certified_key.keys_match().map(|()| certified_key)
            }
        };
        certified_key
            .map_err(|_| TransportError::material("certificate and signing key do not match"))
    }
}

/// Loaded roots and CRLs.
pub struct TrustMaterial {
    roots: Arc<RootCertStore>,
    crls: Vec<CertificateRevocationListDer<'static>>,
}

impl std::fmt::Debug for TrustMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrustMaterial")
            .field("roots", &"[REDACTED]")
            .field("crls", &"[REDACTED]")
            .finish()
    }
}

impl TrustMaterial {
    /// Parses an in-memory trust generation supplied by a secret provider.
    pub fn from_pem(roots_pem: Vec<u8>, crls_pem: Vec<u8>) -> Result<Self, TransportError> {
        parse_trust(roots_pem, crls_pem)
    }

    pub fn roots(&self) -> Arc<RootCertStore> {
        Arc::clone(&self.roots)
    }

    pub fn crls(&self) -> &[CertificateRevocationListDer<'static>] {
        &self.crls
    }
}

/// Client-certificate policy for a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    Disabled,
    Optional,
    Required,
}

/// Loads a PEM certificate chain and private key.
pub fn load_identity(reference: &IdentityRef) -> Result<IdentityMaterial, TransportError> {
    let (certificate_bytes, signing_key) =
        match (&reference.certificate_chain, &reference.private_key) {
            (
                MaterialRef::KubernetesProjected(certificate_path),
                KeyMaterialRef::KubernetesProjected(key_path),
            ) => {
                let mut materials = load_projected_generation(&[
                    (certificate_path, MAX_CERTIFICATE_FILE_BYTES),
                    (key_path, MAX_PRIVATE_KEY_FILE_BYTES),
                ])?
                .into_iter();
                let certificate_bytes = materials.next().ok_or_else(|| {
                    TransportError::material("projected identity has no certificate")
                })?;
                let key_bytes = materials.next().ok_or_else(|| {
                    TransportError::material("projected identity has no private key")
                })?;
                (
                    certificate_bytes,
                    IdentitySigningKey::Local(parse_private_key(key_bytes)?),
                )
            }
            (certificate, KeyMaterialRef::File(path)) => (
                load_material(certificate, MAX_CERTIFICATE_FILE_BYTES)?,
                IdentitySigningKey::Local(parse_private_key(load_strict_file(
                    path,
                    MAX_PRIVATE_KEY_FILE_BYTES,
                )?)?),
            ),
            (certificate, KeyMaterialRef::KubernetesProjected(path)) => (
                load_material(certificate, MAX_CERTIFICATE_FILE_BYTES)?,
                IdentitySigningKey::Local(parse_private_key(load_projected_file(
                    path,
                    MAX_PRIVATE_KEY_FILE_BYTES,
                )?)?),
            ),
            (certificate, KeyMaterialRef::Kms(reference)) => (
                load_material(certificate, MAX_CERTIFICATE_FILE_BYTES)?,
                IdentitySigningKey::External(load_kms_signing_key(reference)?),
            ),
        };

    parse_identity(certificate_bytes, signing_key)
}

fn parse_identity(
    certificate_bytes: Vec<u8>,
    signing_key: IdentitySigningKey,
) -> Result<IdentityMaterial, TransportError> {
    let certificates = CertificateDer::pem_slice_iter(&certificate_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::material("certificate chain is not valid PEM"))?;
    if certificates.is_empty() {
        return Err(TransportError::material(
            "certificate chain contains no certificate",
        ));
    }

    Ok(IdentityMaterial {
        certificates,
        signing_key,
    })
}

fn parse_private_key(key_bytes: Vec<u8>) -> Result<PrivateKeyDer<'static>, TransportError> {
    let key_bytes = Zeroizing::new(key_bytes);
    PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|_| TransportError::material("private key is not valid PEM"))
}

fn load_kms_signing_key(reference: &str) -> Result<Arc<dyn SigningKey>, TransportError> {
    let (scheme, opaque_reference) = reference.split_once(':').ok_or_else(|| {
        TransportError::configuration("KMS signer reference must include a registered scheme")
    })?;
    if opaque_reference.is_empty() {
        return Err(TransportError::configuration(
            "KMS signer reference cannot be empty",
        ));
    }
    let providers = TLS_SIGNER_PROVIDERS
        .get()
        .ok_or_else(|| TransportError::configuration("no KMS TLS signer provider is registered"))?;
    let providers = providers
        .read()
        .map_err(|_| TransportError::configuration("KMS signer registry is unavailable"))?;
    let provider = providers.get(scheme).ok_or_else(|| {
        TransportError::configuration("no KMS TLS signer provider is registered for the scheme")
    })?;
    provider.load_signing_key(opaque_reference)
}

/// Loads a root bundle and non-empty CRL bundle.
pub fn load_trust(reference: &TrustRef) -> Result<TrustMaterial, TransportError> {
    let (root_bytes, crl_bytes) = match (&reference.roots, &reference.crls) {
        (
            MaterialRef::KubernetesProjected(root_path),
            MaterialRef::KubernetesProjected(crl_path),
        ) => {
            let mut materials = load_projected_generation(&[
                (root_path, MAX_TRUST_FILE_BYTES),
                (crl_path, MAX_TRUST_FILE_BYTES),
            ])?
            .into_iter();
            let roots = materials
                .next()
                .ok_or_else(|| TransportError::material("projected trust has no root bundle"))?;
            let crls = materials
                .next()
                .ok_or_else(|| TransportError::material("projected trust has no CRL bundle"))?;
            (roots, crls)
        }
        _ => (
            load_material(&reference.roots, MAX_TRUST_FILE_BYTES)?,
            load_material(&reference.crls, MAX_TRUST_FILE_BYTES)?,
        ),
    };
    parse_trust(root_bytes, crl_bytes)
}

fn parse_trust(root_bytes: Vec<u8>, crl_bytes: Vec<u8>) -> Result<TrustMaterial, TransportError> {
    let root_certificates = CertificateDer::pem_slice_iter(&root_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::material("trust bundle is not valid PEM"))?;
    if root_certificates.is_empty() {
        return Err(TransportError::material(
            "trust bundle contains no root certificate",
        ));
    }
    let mut roots = RootCertStore::empty();
    for certificate in root_certificates {
        roots
            .add(certificate)
            .map_err(|_| TransportError::material("trust bundle contains an invalid root"))?;
    }

    let crls = CertificateRevocationListDer::pem_slice_iter(&crl_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TransportError::material("revocation bundle is not valid PEM"))?;
    if crls.is_empty() {
        return Err(TransportError::material(
            "revocation bundle contains no CRL",
        ));
    }
    Ok(TrustMaterial {
        roots: Arc::new(roots),
        crls,
    })
}

fn load_material(reference: &MaterialRef, limit: u64) -> Result<Vec<u8>, TransportError> {
    match reference {
        MaterialRef::File(path) => load_strict_file(path, limit),
        MaterialRef::KubernetesProjected(path) => load_projected_file(path, limit),
    }
}

fn load_strict_file(path: &Path, limit: u64) -> Result<Vec<u8>, TransportError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(TransportError::material(
                "transport material cannot be a symbolic link",
            ));
        }
    }
    let file = options
        .open(path)
        .map_err(|_| TransportError::material("transport material cannot be opened"))?;
    read_validated_file(file, limit, true)
}

fn load_projected_file(path: &Path, limit: u64) -> Result<Vec<u8>, TransportError> {
    load_projected_generation(&[(path, limit)]).and_then(|mut values| {
        values.pop().ok_or_else(|| {
            TransportError::material("projected material generation contains no value")
        })
    })
}

fn load_projected_generation(inputs: &[(&Path, u64)]) -> Result<Vec<Vec<u8>>, TransportError> {
    let mut generation_directory: Option<PathBuf> = None;
    let mut values = Vec::with_capacity(inputs.len());
    for (path, limit) in inputs {
        let root = projected_volume_root(path)?;
        let canonical_root = root
            .canonicalize()
            .map_err(|_| TransportError::material("projected volume root cannot be resolved"))?;
        let canonical_path = path
            .canonicalize()
            .map_err(|_| TransportError::material("projected material cannot be resolved"))?;
        if !canonical_path.starts_with(&canonical_root) {
            return Err(TransportError::material(
                "projected material resolves outside its volume root",
            ));
        }
        let parent = canonical_path.parent().ok_or_else(|| {
            TransportError::material("projected material has no generation directory")
        })?;
        if generation_directory
            .as_deref()
            .is_some_and(|generation| generation != parent)
        {
            return Err(TransportError::generation(
                "projected material resolves to a mixed generation",
            ));
        }
        generation_directory = Some(parent.to_path_buf());
        let file = File::open(&canonical_path)
            .map_err(|_| TransportError::material("projected material cannot be opened"))?;
        values.push(read_validated_file(file, *limit, false)?);
    }
    Ok(values)
}

fn projected_volume_root(path: &Path) -> Result<PathBuf, TransportError> {
    path.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| TransportError::material("projected material has no volume root"))
}

fn read_validated_file(
    mut file: File,
    limit: u64,
    require_owner_only: bool,
) -> Result<Vec<u8>, TransportError> {
    let metadata = file
        .metadata()
        .map_err(|_| TransportError::material("transport material metadata cannot be read"))?;
    if !metadata.is_file() {
        return Err(TransportError::material(
            "transport material must be a regular file",
        ));
    }
    if metadata.len() == 0 || metadata.len() > limit {
        return Err(TransportError::material(
            "transport material has an invalid size",
        ));
    }
    #[cfg(unix)]
    if require_owner_only {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(TransportError::material(
                "transport material permissions must be 0600 or stricter",
            ));
        }
    }
    let capacity = usize::try_from(metadata.len())
        .map_err(|_| TransportError::material("transport material is too large"))?;
    let mut bytes = Vec::with_capacity(capacity);
    file.read_to_end(&mut bytes)
        .map_err(|_| TransportError::material("transport material cannot be read"))?;
    Ok(bytes)
}

/// Builds a TLS 1.3 server config with the requested client-auth policy.
pub fn build_server_config(
    identity: IdentityMaterial,
    client_trust: Option<&TrustMaterial>,
    client_auth: ClientAuth,
    alpn_protocols: &[&[u8]],
) -> Result<ServerConfig, TransportError> {
    install_default_crypto_provider()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified_key = identity.into_certified_key(&provider)?;
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::configuration("TLS 1.3 provider is unavailable"))?;
    let resolver = Arc::new(SingleCertAndKey::from(certified_key));

    let mut config = match client_auth {
        ClientAuth::Disabled => builder.with_no_client_auth().with_cert_resolver(resolver),
        ClientAuth::Optional | ClientAuth::Required => {
            let trust = client_trust.ok_or_else(|| {
                TransportError::configuration("client authentication requires a trust bundle")
            })?;
            let verifier = WebPkiClientVerifier::builder(trust.roots())
                .with_crls(trust.crls().iter().cloned());
            let verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> =
                if client_auth == ClientAuth::Optional {
                    verifier
                        .allow_unauthenticated()
                        .build()
                        .map_err(map_verifier_error)?
                } else {
                    verifier.build().map_err(map_verifier_error)?
                };
            builder
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(resolver)
        }
    };
    config.alpn_protocols = alpn_protocols.iter().map(|value| value.to_vec()).collect();
    Ok(config)
}

/// Builds a TLS 1.3 client config with optional workload identity.
pub fn build_client_config(
    trust: &TrustMaterial,
    identity: Option<IdentityMaterial>,
    alpn_protocols: &[&[u8]],
) -> Result<ClientConfig, TransportError> {
    install_default_crypto_provider()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(trust.roots(), provider.clone())
        .with_crls(trust.crls().iter().cloned())
        .build()
        .map_err(map_verifier_error)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::configuration("TLS 1.3 provider is unavailable"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = if let Some(identity) = identity {
        let certified_key = identity.into_certified_key(builder.crypto_provider())?;
        builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)))
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = alpn_protocols.iter().map(|value| value.to_vec()).collect();
    Ok(config)
}

/// Builds one production client TLS config from the canonical environment references.
///
/// HTTP, gRPC and Bolt clients use this boundary so roots, CRLs, optional workload
/// identity and the explicit verification name cannot drift between protocols.
///
/// # Errors
///
/// Fails closed when any required reference is missing, malformed or cannot be loaded.
pub fn production_client_config_from_environment(
    alpn_protocols: &[&[u8]],
) -> Result<(ClientConfig, String), TransportError> {
    let required = |name: &str| {
        std::env::var(name).map_err(|_| {
            TransportError::configuration("production client transport environment is incomplete")
        })
    };
    let trust = TrustRef {
        roots: MaterialRef::from_str(&required("ZETA4G_CLIENT_SERVER_ROOTS_REF")?)?,
        crls: MaterialRef::from_str(&required("ZETA4G_CLIENT_SERVER_CRLS_REF")?)?,
    };
    let certificate = std::env::var("ZETA4G_CLIENT_WORKLOAD_CERT_REF").ok();
    let key = std::env::var("ZETA4G_CLIENT_WORKLOAD_KEY_REF").ok();
    let identity = match (certificate, key) {
        (Some(certificate), Some(key)) => Some(load_identity(&IdentityRef {
            certificate_chain: MaterialRef::from_str(&certificate)?,
            private_key: KeyMaterialRef::from_str(&key)?,
        })?),
        (None, None) => None,
        _ => {
            return Err(TransportError::configuration(
                "production client identity references must be set together",
            ));
        }
    };
    let server_name = required("ZETA4G_CLIENT_SERVER_NAME")?;
    let _ = validated_server_name(&server_name)?;
    let config = build_client_config(&load_trust(&trust)?, identity, alpn_protocols)?;
    Ok((config, server_name))
}

/// Installs the canonical process-wide rustls provider before any library can
/// ask rustls to infer one from the dependency feature graph.
pub fn install_default_crypto_provider() -> Result<(), TransportError> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return Ok(());
    }
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
        && rustls::crypto::CryptoProvider::get_default().is_none()
    {
        return Err(TransportError::configuration(
            "TLS crypto provider could not be installed",
        ));
    }
    Ok(())
}

/// Verifies a server leaf and its intermediates against the configured roots,
/// CRLs, time and exact target name before a listener or workload is created.
pub fn verify_server_identity(
    identity: &IdentityMaterial,
    trust: &TrustMaterial,
    expected_names: &[&str],
) -> Result<(), TransportError> {
    validate_server_identity(identity, expected_names)?;
    let expected_name = expected_names
        .first()
        .ok_or_else(|| TransportError::identity("an expected server name is required"))?;
    let verifier = WebPkiServerVerifier::builder_with_provider(
        trust.roots(),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .with_crls(trust.crls().iter().cloned())
    .build()
    .map_err(map_verifier_error)?;
    let (leaf, intermediates) = certificate_chain_parts(identity)?;
    verifier
        .verify_server_cert(
            leaf,
            intermediates,
            &validated_server_name(expected_name)?,
            &[],
            rustls::pki_types::UnixTime::now(),
        )
        .map_err(map_peer_verification_error)?;
    Ok(())
}

/// Verifies a workload leaf and its intermediates against private roots and
/// CRLs, then applies the closed URI SAN binding.
pub fn verify_workload_identity(
    identity: &IdentityMaterial,
    trust: &TrustMaterial,
    expected: &ExpectedWorkloadBinding<'_>,
) -> Result<(), TransportError> {
    validate_workload_identity(identity, expected)?;
    let verifier = WebPkiClientVerifier::builder(trust.roots())
        .with_crls(trust.crls().iter().cloned())
        .build()
        .map_err(map_verifier_error)?;
    let (leaf, intermediates) = certificate_chain_parts(identity)?;
    verifier
        .verify_client_cert(leaf, intermediates, rustls::pki_types::UnixTime::now())
        .map_err(map_peer_verification_error)?;
    Ok(())
}

fn certificate_chain_parts(
    identity: &IdentityMaterial,
) -> Result<(&CertificateDer<'static>, &[CertificateDer<'static>]), TransportError> {
    identity
        .certificates
        .split_first()
        .ok_or_else(|| TransportError::material("certificate chain contains no certificate"))
}

fn map_verifier_error(error: rustls::server::VerifierBuilderError) -> TransportError {
    let message = match error {
        rustls::server::VerifierBuilderError::NoRootAnchors => {
            "trust bundle contains no usable root"
        }
        rustls::server::VerifierBuilderError::InvalidCrl(_) => {
            return TransportError::revoked("revocation bundle contains an invalid CRL");
        }
        _ => "certificate verifier configuration is invalid",
    };
    TransportError::material(message)
}

fn map_peer_verification_error(error: rustls::Error) -> TransportError {
    use rustls::CertificateError;

    match error {
        rustls::Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => TransportError::validity("peer certificate is outside its validity period"),
        rustls::Error::InvalidCertificate(
            CertificateError::Revoked
            | CertificateError::UnknownRevocationStatus
            | CertificateError::ExpiredRevocationList
            | CertificateError::ExpiredRevocationListContext { .. },
        )
        | rustls::Error::InvalidCertRevocationList(_) => {
            TransportError::revoked("peer certificate revocation verification failed")
        }
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName
            | CertificateError::NotValidForNameContext { .. }
            | CertificateError::InvalidPurpose
            | CertificateError::InvalidPurposeContext { .. },
        ) => TransportError::identity("peer certificate identity verification failed"),
        rustls::Error::InvalidCertificate(_) => {
            TransportError::untrusted("peer certificate trust verification failed")
        }
        _ => TransportError::untrusted("peer certificate verification failed"),
    }
}

/// Extracts exactly one canonical workload URI SAN from a verified leaf.
pub fn project_workload_identity(
    certificate: &CertificateDer<'_>,
) -> Result<WorkloadId, TransportError> {
    let (_, parsed) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| TransportError::material("workload certificate is malformed"))?;
    let san = parsed
        .subject_alternative_name()
        .map_err(|_| TransportError::identity("workload certificate SAN is malformed"))?
        .ok_or_else(|| TransportError::identity("workload certificate has no SAN"))?;
    let [GeneralName::URI(uri)] = san.value.general_names.as_slice() else {
        return Err(TransportError::identity(
            "workload certificate SAN must contain exactly one URI",
        ));
    };
    WorkloadId::parse(uri)
}

/// Validates the pre-handshake profile of a public server leaf.
pub fn validate_server_identity(
    identity: &IdentityMaterial,
    expected_dns_names: &[&str],
) -> Result<(), TransportError> {
    let leaf = identity
        .certificates()
        .first()
        .ok_or_else(|| TransportError::material("server identity has no leaf certificate"))?;
    let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|_| TransportError::material("server certificate is malformed"))?;
    validate_end_entity_constraints(
        &parsed,
        "server certificate must be an end-entity certificate",
    )?;
    if !parsed.validity().is_valid() {
        return Err(TransportError::validity(
            "server certificate is not currently valid",
        ));
    }
    let key_usage = parsed
        .key_usage()
        .map_err(|_| TransportError::identity("server key usage is malformed"))?
        .ok_or_else(|| TransportError::identity("server key usage is missing"))?;
    if !key_usage.value.digital_signature() {
        return Err(TransportError::identity(
            "server certificate cannot sign TLS handshakes",
        ));
    }
    let eku = parsed
        .extended_key_usage()
        .map_err(|_| TransportError::identity("server EKU is malformed"))?
        .ok_or_else(|| TransportError::identity("server EKU is missing"))?;
    if !eku.value.server_auth {
        return Err(TransportError::identity(
            "server certificate is missing serverAuth EKU",
        ));
    }
    let san = parsed
        .subject_alternative_name()
        .map_err(|_| TransportError::identity("server SAN is malformed"))?
        .ok_or_else(|| TransportError::identity("server SAN is missing"))?;
    for expected in expected_dns_names {
        let expected_ip = expected.parse::<std::net::IpAddr>().ok();
        let present = san.value.general_names.iter().any(|name| match name {
            GeneralName::DNSName(value) => expected_ip.is_none() && value == expected,
            GeneralName::IPAddress(value) => expected_ip.is_some_and(|address| match address {
                std::net::IpAddr::V4(address) => *value == address.octets().as_slice(),
                std::net::IpAddr::V6(address) => *value == address.octets().as_slice(),
            }),
            _ => false,
        });
        if !present {
            return Err(TransportError::identity(
                "server certificate does not cover an advertised DNS or IP name",
            ));
        }
    }
    Ok(())
}

/// Validates lifetime, clientAuth profile, URI SAN and expected workload binding.
pub fn validate_workload_identity(
    identity: &IdentityMaterial,
    expected: &ExpectedWorkloadBinding<'_>,
) -> Result<WorkloadId, TransportError> {
    let leaf = identity
        .certificates()
        .first()
        .ok_or_else(|| TransportError::material("workload identity has no leaf certificate"))?;
    let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|_| TransportError::material("workload certificate is malformed"))?;
    validate_end_entity_constraints(
        &parsed,
        "workload certificate must be an end-entity certificate",
    )?;
    if !parsed.validity().is_valid() {
        return Err(TransportError::validity(
            "workload certificate is not currently valid",
        ));
    }
    let key_usage = parsed
        .key_usage()
        .map_err(|_| TransportError::identity("workload key usage is malformed"))?
        .ok_or_else(|| TransportError::identity("workload key usage is missing"))?;
    if !key_usage.value.digital_signature() {
        return Err(TransportError::identity(
            "workload certificate cannot sign TLS handshakes",
        ));
    }
    let eku = parsed
        .extended_key_usage()
        .map_err(|_| TransportError::identity("workload EKU is malformed"))?
        .ok_or_else(|| TransportError::identity("workload EKU is missing"))?;
    if !eku.value.client_auth {
        return Err(TransportError::identity(
            "workload certificate is missing clientAuth EKU",
        ));
    }
    let workload = project_workload_identity(leaf)?;
    workload.ensure_expected(
        expected.trust_domain,
        expected.cluster_id,
        expected.kind,
        expected.subject,
    )?;
    Ok(workload)
}

fn validate_end_entity_constraints(
    certificate: &X509Certificate<'_>,
    invalid_profile_message: &'static str,
) -> Result<(), TransportError> {
    let constraints = certificate
        .basic_constraints()
        .map_err(|_| TransportError::identity("certificate basic constraints are malformed"))?
        .ok_or_else(|| TransportError::identity("certificate basic constraints are missing"))?;
    if constraints.value.ca || constraints.value.path_len_constraint.is_some() {
        return Err(TransportError::identity(invalid_profile_message));
    }
    Ok(())
}

/// Ensures that a server name can be represented without DNS/IP fallback.
pub fn validated_server_name(name: &str) -> Result<ServerName<'static>, TransportError> {
    ServerName::try_from(name.to_string())
        .map_err(|_| TransportError::identity("TLS server name is invalid"))
}

/// Opens a Tonic channel through the canonical rustls client verifier.
///
/// The caller supplies an explicit server name; address-to-SNI inference and
/// plaintext fallback are deliberately unavailable.
pub async fn connect_tonic(
    address: &str,
    server_name: ServerName<'static>,
    config: Arc<ClientConfig>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    // The custom connector below returns an already-authenticated TLS stream.
    // Keep the Endpoint URI plaintext so Tonic does not try to add a second
    // TLS layer around that stream.
    let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{address}"))?
        .connect_timeout(connect_timeout)
        .timeout(request_timeout);
    let connector = tower::service_fn(move |uri: http::Uri| {
        let tls = tokio_rustls::TlsConnector::from(config.clone());
        let server_name = server_name.clone();
        async move {
            let host = uri.host().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "TLS endpoint has no host")
            })?;
            let port = uri.port_u16().unwrap_or(443);
            let tcp = tokio::net::TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true)?;
            tls.connect(server_name, tcp)
                .await
                .map(hyper_util::rt::TokioIo::new)
                .map_err(std::io::Error::other)
        }
    });
    endpoint.connect_with_connector(connector).await
}

/// Closed connector state prevents production callers from constructing a
/// channel without a verified TLS generation.
#[derive(Clone)]
pub struct TonicConnector {
    mode: TransportMode,
    generations: Option<Arc<TransportGenerationStore<ClientConfig>>>,
    channels: Arc<tokio::sync::RwLock<HashMap<(String, String), (u64, tonic::transport::Channel)>>>,
}

#[derive(Debug, thiserror::Error)]
pub enum TonicConnectorError {
    #[error("invalid secure connector state")]
    InvalidState,
    #[error(transparent)]
    Transport(#[from] tonic::transport::Error),
    #[error(transparent)]
    Policy(#[from] TransportError),
}

impl std::fmt::Debug for TonicConnector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TonicConnector")
            .field("mode", &self.mode)
            .field(
                "generations",
                &self.generations.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl TonicConnector {
    pub fn production(config: Arc<ClientConfig>) -> Self {
        Self {
            mode: TransportMode::ProductionTls,
            generations: Some(Arc::new(TransportGenerationStore::new(
                TransportGeneration::from_nonzero(NonZeroU64::MIN, (*config).clone()),
            ))),
            channels: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        }
    }

    pub fn production_generation(generation: TransportGeneration<ClientConfig>) -> Self {
        Self {
            mode: TransportMode::ProductionTls,
            generations: Some(Arc::new(TransportGenerationStore::new(generation))),
            channels: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        }
    }

    pub fn local_test_plaintext() -> Self {
        Self {
            mode: TransportMode::LocalTestPlaintext,
            generations: None,
            channels: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        }
    }

    pub fn install_generation(
        &self,
        generation: TransportGeneration<ClientConfig>,
    ) -> Result<(), TransportError> {
        self.generations
            .as_ref()
            .ok_or_else(TransportError::secure_transport_required)?
            .install(generation)
    }

    pub async fn connect(
        &self,
        address: &str,
        server_name: &str,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<tonic::transport::Channel, TonicConnectorError> {
        match self.mode {
            TransportMode::ProductionTls => {
                let generations = self
                    .generations
                    .as_ref()
                    .ok_or(TonicConnectorError::InvalidState)?;
                let (generation, config) = generations.current()?;
                let key = (address.to_string(), server_name.to_string());
                if let Some((cached_generation, channel)) = self.channels.read().await.get(&key)
                    && *cached_generation == generation
                {
                    return Ok(channel.clone());
                }
                let server_name = validated_server_name(server_name)?;
                let channel = connect_tonic(
                    address,
                    server_name,
                    config,
                    connect_timeout,
                    request_timeout,
                )
                .await?;
                self.channels
                    .write()
                    .await
                    .insert(key, (generation, channel.clone()));
                Ok(channel)
            }
            TransportMode::LocalTestPlaintext => {
                let socket = address.parse::<std::net::SocketAddr>().map_err(|_| {
                    TonicConnectorError::Policy(TransportError::secure_transport_required())
                })?;
                if !socket.ip().is_loopback() {
                    return Err(TonicConnectorError::Policy(
                        TransportError::secure_transport_required(),
                    ));
                }
                tonic::transport::Endpoint::from_shared(format!("http://{address}"))?
                    .connect_timeout(connect_timeout)
                    .timeout(request_timeout)
                    .connect()
                    .await
                    .map_err(Into::into)
            }
        }
    }
}

/// Stable, redacted transport failure.
#[derive(Debug, thiserror::Error)]
#[error("[{code}] {message}")]
pub struct TransportError {
    code: String,
    message: &'static str,
}

impl TransportError {
    fn new(code: zeta4g_common::ErrorCode, message: &'static str) -> Self {
        Self {
            code: code.full_code(),
            message,
        }
    }

    pub fn configuration(message: &'static str) -> Self {
        Self::new(codes::server::TLS_CONFIGURATION_INVALID, message)
    }

    pub fn material(message: &'static str) -> Self {
        Self::new(codes::server::TLS_MATERIAL_INVALID, message)
    }

    pub fn identity(message: &'static str) -> Self {
        Self::new(codes::server::TLS_IDENTITY_MISMATCH, message)
    }

    pub fn untrusted(message: &'static str) -> Self {
        Self::new(codes::server::TLS_PEER_UNTRUSTED, message)
    }

    pub fn validity(message: &'static str) -> Self {
        Self::new(codes::server::TLS_IDENTITY_EXPIRED, message)
    }

    pub fn revoked(message: &'static str) -> Self {
        Self::new(codes::server::TLS_IDENTITY_REVOKED, message)
    }

    pub fn secure_transport_required() -> Self {
        Self::new(
            codes::server::TLS_SECURE_TRANSPORT_REQUIRED,
            "secure transport is required",
        )
    }

    pub fn workload_required() -> Self {
        Self::new(
            codes::server::TLS_WORKLOAD_REQUIRED,
            "a verified workload identity is required",
        )
    }

    pub fn generation(message: &'static str) -> Self {
        Self::new(codes::server::TLS_GENERATION_REJECTED, message)
    }

    pub fn rotation_incomplete(message: &'static str) -> Self {
        Self::new(codes::server::TLS_ROTATION_INCOMPLETE, message)
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub const fn public_message(&self) -> &'static str {
        self.message
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
        DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
        KeyUsagePurpose, SanType, SerialNumber,
    };
    use rustls::pki_types::UnixTime;
    use tempfile::TempDir;

    use super::*;

    #[derive(Debug)]
    struct TestSignerProvider {
        key: Arc<dyn SigningKey>,
    }

    impl TlsSignerProvider for TestSignerProvider {
        fn load_signing_key(&self, reference: &str) -> Result<Arc<dyn SigningKey>, TransportError> {
            if reference != "key-1" {
                return Err(TransportError::material("test KMS key was not found"));
            }
            Ok(self.key.clone())
        }
    }

    #[test]
    fn workload_uri_is_closed_and_stable() -> Result<(), Box<dyn std::error::Error>> {
        let identity =
            WorkloadId::parse("spiffe://example.test/zeta4g/cluster-a/cluster-peer/node-1")?;
        assert_eq!(identity.trust_domain(), "example.test");
        assert_eq!(identity.cluster_id(), "cluster-a");
        assert_eq!(identity.kind(), WorkloadKind::ClusterPeer);
        assert_eq!(identity.subject(), "node-1");
        assert!(identity.opaque_principal_id().starts_with("workload."));
        assert!(WorkloadId::parse("spiffe://example.test/zeta4g/cluster-a/admin/node-1").is_err());
        Ok(())
    }

    #[test]
    fn material_debug_is_redacted() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture_identity()?;
        let identity = load_identity(&fixture.reference)?;
        let debug = format!("{identity:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("PRIVATE KEY"));
        let reference_canary = "/private/transport/reference-canary";
        let identity_ref = IdentityRef {
            certificate_chain: MaterialRef::File(reference_canary.into()),
            private_key: KeyMaterialRef::Kms(reference_canary.to_string()),
        };
        let trust_ref = TrustRef {
            roots: MaterialRef::File(reference_canary.into()),
            crls: MaterialRef::KubernetesProjected(reference_canary.into()),
        };
        assert!(!format!("{identity_ref:?}").contains(reference_canary));
        assert!(!format!("{trust_ref:?}").contains(reference_canary));
        Ok(())
    }

    #[test]
    fn strict_file_loader_rejects_group_readable_key() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture_identity()?;
        fs::set_permissions(&fixture.key_path, fs::Permissions::from_mode(0o640))?;
        let error = load_identity(&fixture.reference).err();
        assert!(error.is_some_and(|value| value.code() == "SV-TLS-002"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn projected_loader_rejects_mixed_atomic_writer_generations()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir()?;
        let first = directory.path().join("..generation-1");
        let second = directory.path().join("..generation-2");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        fs::write(first.join("cert"), b"first")?;
        fs::write(second.join("key"), b"second")?;
        symlink(first.join("cert"), directory.path().join("cert"))?;
        symlink(second.join("key"), directory.path().join("key"))?;

        let error = load_projected_generation(&[
            (&directory.path().join("cert"), 32),
            (&directory.path().join("key"), 32),
        ])
        .err()
        .ok_or("mixed projected generations were accepted")?;
        assert_eq!(
            error.code(),
            codes::server::TLS_GENERATION_REJECTED.full_code()
        );
        Ok(())
    }

    #[test]
    fn server_config_rejects_mismatched_key() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture_identity()?;
        let other = fixture_identity()?;
        fs::copy(other.key_path, &fixture.key_path)?;
        let identity = load_identity(&fixture.reference)?;
        let error = build_server_config(identity, None, ClientAuth::Disabled, &[b"h2"]).err();
        assert!(error.is_some_and(|value| value.code() == "SV-TLS-002"));
        Ok(())
    }

    #[test]
    fn registered_kms_signer_builds_identity_without_exporting_key_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture_identity()?;
        let key = parse_private_key(fs::read(&fixture.key_path)?)?;
        let crypto = rustls::crypto::ring::default_provider();
        let signing_key = crypto.key_provider.load_private_key(key)?;
        register_tls_signer_provider(
            "test-hsm",
            Arc::new(TestSignerProvider { key: signing_key }),
        )?;
        let identity = load_identity(&IdentityRef {
            certificate_chain: fixture.reference.certificate_chain.clone(),
            private_key: KeyMaterialRef::Kms("test-hsm:key-1".to_string()),
        })?;
        assert!(build_server_config(identity, None, ClientAuth::Disabled, &[b"h2"]).is_ok());
        Ok(())
    }

    #[test]
    fn certificate_projects_one_workload_identity() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = fixture_identity()?;
        let identity = load_identity(&fixture.reference)?;
        let workload = project_workload_identity(&identity.certificates()[0])?;
        assert_eq!(workload.kind(), WorkloadKind::ClusterPeer);
        assert_eq!(workload.subject(), "node-1");
        Ok(())
    }

    #[test]
    fn workload_profile_rejects_wrong_audience_and_kind() -> Result<(), Box<dyn std::error::Error>>
    {
        let fixture = fixture_identity()?;
        let identity = load_identity(&fixture.reference)?;
        let valid = ExpectedWorkloadBinding {
            trust_domain: "example.test",
            cluster_id: "cluster-a",
            kind: WorkloadKind::ClusterPeer,
            subject: Some("node-1"),
        };
        assert!(validate_workload_identity(&identity, &valid).is_ok());
        for binding in [
            ExpectedWorkloadBinding {
                cluster_id: "cluster-b",
                ..valid
            },
            ExpectedWorkloadBinding {
                kind: WorkloadKind::Operator,
                ..valid
            },
            ExpectedWorkloadBinding {
                subject: Some("node-2"),
                ..valid
            },
        ] {
            let error = validate_workload_identity(&identity, &binding)
                .err()
                .ok_or("wrong workload binding was accepted")?;
            assert_eq!(error.code(), "SV-TLS-004");
        }
        Ok(())
    }

    #[test]
    fn generation_store_rejects_replay_and_rollback() -> Result<(), Box<dyn std::error::Error>> {
        let store = TransportGenerationStore::new(TransportGeneration::new(7, "active")?);
        assert!(store.install(TransportGeneration::new(8, "next")?).is_ok());
        for id in [8, 7, 1] {
            let error = store
                .install(TransportGeneration::new(id, "rejected")?)
                .err()
                .ok_or("rollback generation was accepted")?;
            assert_eq!(error.code(), "SV-TLS-009");
        }
        let (id, value) = store.current()?;
        assert_eq!(id, 8);
        assert_eq!(*value, "next");
        Ok(())
    }

    #[test]
    fn trust_rotation_requires_overlap_leaf_reissue_and_quorum()
    -> Result<(), Box<dyn std::error::Error>> {
        let evidence = |generation,
                        accepts_previous_root,
                        accepts_next_root,
                        leaf_signed_by_next_root| TrustRotationCandidate {
            generation,
            accepts_previous_root,
            accepts_next_root,
            leaf_signed_by_next_root,
            observed_for: ROTATION_OBSERVATION_INTERVAL,
            ready_voters: 2,
            total_voters: 3,
        };

        let overlap = validate_trust_rotation_transition(
            1,
            TrustRotationPhase::Stable,
            evidence(2, true, true, false),
        )?;
        let leaf = validate_trust_rotation_transition(2, overlap, evidence(3, true, true, true))?;
        let stable = validate_trust_rotation_transition(3, leaf, evidence(4, false, true, true))?;
        assert_eq!(stable, TrustRotationPhase::Stable);

        let wrong_order = validate_trust_rotation_transition(
            1,
            TrustRotationPhase::Stable,
            evidence(2, false, true, true),
        )
        .err()
        .ok_or("root contraction was accepted before trust overlap")?;
        assert_eq!(
            wrong_order.code(),
            codes::server::TLS_GENERATION_REJECTED.full_code()
        );

        let no_quorum = validate_trust_rotation_transition(
            1,
            TrustRotationPhase::Stable,
            TrustRotationCandidate {
                ready_voters: 1,
                ..evidence(2, true, true, false)
            },
        )
        .err()
        .ok_or("rotation without quorum was accepted")?;
        assert_eq!(
            no_quorum.code(),
            codes::server::TLS_ROTATION_INCOMPLETE.full_code()
        );
        Ok(())
    }

    #[tokio::test]
    async fn local_plaintext_connector_rejects_non_loopback() {
        let error = TonicConnector::local_test_plaintext()
            .connect(
                "192.0.2.10:9046",
                "192.0.2.10",
                Duration::from_millis(10),
                Duration::from_millis(10),
            )
            .await
            .err();
        assert!(matches!(
            error,
            Some(TonicConnectorError::Policy(ref error)) if error.code() == "SV-TLS-008"
        ));
    }

    #[test]
    fn webpki_rejects_revoked_and_wrong_server_name() -> Result<(), Box<dyn std::error::Error>> {
        let (identity, trust) = server_fixture(true, true, false)?;
        let revoked = verify_server_identity(&identity, &trust, &["server.example"])
            .err()
            .ok_or("revoked server certificate was accepted")?;
        assert_eq!(
            revoked.code(),
            codes::server::TLS_IDENTITY_REVOKED.full_code()
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(trust.roots(), provider)
            .with_crls(trust.crls().iter().cloned())
            .build()?;
        let leaf = identity
            .certificates()
            .first()
            .ok_or("server fixture has no leaf")?;
        assert!(
            verifier
                .verify_server_cert(
                    leaf,
                    &[],
                    &validated_server_name("server.example")?,
                    &[],
                    UnixTime::now(),
                )
                .is_err()
        );
        assert!(
            verifier
                .verify_server_cert(
                    leaf,
                    &[],
                    &validated_server_name("server.example")?,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(1_900_000_000)),
                )
                .is_err()
        );

        let (identity, trust) = server_fixture(false, true, false)?;
        assert!(verify_server_identity(&identity, &trust, &["server.example"]).is_ok());
        let wrong_name = verify_server_identity(&identity, &trust, &["wrong.example"])
            .err()
            .ok_or("wrong server name was accepted")?;
        assert_eq!(
            wrong_name.code(),
            codes::server::TLS_IDENTITY_MISMATCH.full_code()
        );
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(trust.roots(), provider)
            .with_crls(trust.crls().iter().cloned())
            .build()?;
        let leaf = identity
            .certificates()
            .first()
            .ok_or("server fixture has no leaf")?;
        assert!(
            verifier
                .verify_server_cert(
                    leaf,
                    &[],
                    &validated_server_name("wrong.example")?,
                    &[],
                    UnixTime::now(),
                )
                .is_err()
        );
        assert!(
            verifier
                .verify_server_cert(
                    leaf,
                    &[],
                    &validated_server_name("server.example")?,
                    &[],
                    UnixTime::since_unix_epoch(Duration::from_secs(1_900_000_000)),
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn verifier_errors_map_to_stable_transport_codes() {
        for error in [
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet),
        ] {
            assert_eq!(
                map_peer_verification_error(error).code(),
                codes::server::TLS_IDENTITY_EXPIRED.full_code()
            );
        }
        for error in [
            rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked),
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownRevocationStatus),
        ] {
            assert_eq!(
                map_peer_verification_error(error).code(),
                codes::server::TLS_IDENTITY_REVOKED.full_code()
            );
        }
        assert_eq!(
            map_peer_verification_error(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
            .code(),
            codes::server::TLS_PEER_UNTRUSTED.full_code()
        );
    }

    #[test]
    fn certificate_profile_rejects_missing_eku() -> Result<(), Box<dyn std::error::Error>> {
        let (identity, _) = server_fixture(false, false, false)?;
        let error = validate_server_identity(&identity, &["server.example"])
            .err()
            .ok_or("server certificate without EKU was accepted")?;
        assert_eq!(error.code(), "SV-TLS-004");
        Ok(())
    }

    #[test]
    fn certificate_profile_rejects_ca_leaf() -> Result<(), Box<dyn std::error::Error>> {
        let (identity, _) = server_fixture(false, true, true)?;
        let error = validate_server_identity(&identity, &["server.example"])
            .err()
            .ok_or("CA certificate was accepted as a server leaf")?;
        assert_eq!(error.code(), "SV-TLS-004");
        Ok(())
    }

    fn server_fixture(
        revoked: bool,
        server_eku: bool,
        is_ca: bool,
    ) -> Result<(IdentityMaterial, TrustMaterial), Box<dyn std::error::Error>> {
        let issuer_key = KeyPair::generate()?;
        let mut issuer_params = CertificateParams::new(Vec::<String>::new())?;
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let issuer = CertifiedIssuer::self_signed(issuer_params, issuer_key)?;

        let key_pair = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec!["server.example".to_string()])?;
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2027, 1, 1);
        params.serial_number = Some(SerialNumber::from(42_u64));
        params.is_ca = if is_ca {
            IsCa::Ca(BasicConstraints::Unconstrained)
        } else {
            IsCa::ExplicitNoCa
        };
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if server_eku {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
        let certificate = params.signed_by(&key_pair, &issuer)?;
        let crl = CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2025, 1, 1),
            next_update: rcgen::date_time_ymd(2030, 1, 1),
            crl_number: SerialNumber::from(1_u64),
            issuing_distribution_point: None,
            revoked_certs: if revoked {
                vec![rcgen::RevokedCertParams {
                    serial_number: SerialNumber::from(42_u64),
                    revocation_time: rcgen::date_time_ymd(2025, 1, 2),
                    reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                    invalidity_date: None,
                }]
            } else {
                Vec::new()
            },
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)?;
        Ok((
            IdentityMaterial::from_pem(
                certificate.pem().into_bytes(),
                key_pair.serialize_pem().into_bytes(),
            )?,
            TrustMaterial::from_pem(issuer.pem().into_bytes(), crl.pem()?.into_bytes())?,
        ))
    }

    struct IdentityFixture {
        _directory: TempDir,
        key_path: PathBuf,
        reference: IdentityRef,
    }

    fn fixture_identity() -> Result<IdentityFixture, Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let key_pair = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, "node-1");
        params.distinguished_name = distinguished_name;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::URI(
            "spiffe://example.test/zeta4g/cluster-a/cluster-peer/node-1".try_into()?,
        )];
        let issuer_key = KeyPair::generate()?;
        let mut issuer_params = CertificateParams::new(Vec::<String>::new())?;
        issuer_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        issuer_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let issuer = CertifiedIssuer::self_signed(issuer_params, issuer_key)?;
        let certificate = params.signed_by(&key_pair, &issuer)?;
        let cert_path = directory.path().join("tls.crt");
        let key_path = directory.path().join("tls.key");
        fs::write(&cert_path, certificate.pem())?;
        fs::write(&key_path, key_pair.serialize_pem())?;
        fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        Ok(IdentityFixture {
            reference: IdentityRef {
                certificate_chain: MaterialRef::File(cert_path),
                private_key: KeyMaterialRef::File(key_path.clone()),
            },
            _directory: directory,
            key_path,
        })
    }
}
