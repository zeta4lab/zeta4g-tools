//! Purpose-separated data-at-rest protection.
//!
//! Envelopes are authenticated and versioned. Unknown versions, algorithms,
//! key identities or purposes are errors; this crate has no plaintext fallback.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use zeta4g_audit::AuditSealKey;

/// Current protected envelope schema.
pub const PROTECTED_ENVELOPE_VERSION: u16 = 1;
/// Current algorithm identifier.
pub const AES_256_GCM_ALGORITHM: &str = "aes-256-gcm";
const KEY_LENGTH: usize = 32;
const NONCE_LENGTH: usize = 12;
const MAX_KEY_ID_LENGTH: usize = 160;
const CLUSTER_SCOPED_NODE_BINDING: &str = "\0cluster-scoped";

/// Protection failures. None of these failures permit plaintext fallback.
#[derive(Debug, thiserror::Error)]
pub enum ProtectionError {
    #[error("data protection configuration is invalid")]
    InvalidConfiguration,
    #[error("data protection key material is unavailable")]
    KeyUnavailable,
    #[error("data protection key identity or version does not match")]
    KeyMismatch,
    #[error("protected envelope version or algorithm is unsupported")]
    UnsupportedEnvelope,
    #[error("protected ciphertext authentication failed")]
    AuthenticationFailed,
    #[error("protected path violates owner-only policy")]
    PathPolicy,
    #[error("protected volume identity does not match")]
    VolumeMismatch,
    #[error("protected storage operation failed")]
    Storage(#[source] std::io::Error),
}

impl PartialEq for ProtectionError {
    fn eq(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

impl Eq for ProtectionError {}

impl From<std::io::Error> for ProtectionError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error)
    }
}

/// Cryptographic purpose. Keys are never reused across these domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyPurpose {
    Wal,
    Snapshot,
    Backup,
    AuditSeal,
}

/// Lifecycle state for a key version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyState {
    Prepared,
    ActiveWrite,
    Readable,
    Retired,
    Compromised,
}

/// Public, non-secret key metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyDescriptor {
    pub purpose: KeyPurpose,
    pub key_id: String,
    pub version: u64,
    pub state: KeyState,
}

impl KeyDescriptor {
    /// Validates an externally configured descriptor.
    pub fn validate(&self) -> Result<(), ProtectionError> {
        let valid_id = !self.key_id.is_empty()
            && self.key_id.len() <= MAX_KEY_ID_LENGTH
            && self
                .key_id
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_lowercase())
            && self.key_id.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
            });
        if !valid_id || self.version == 0 {
            return Err(ProtectionError::InvalidConfiguration);
        }
        Ok(())
    }
}

/// Fixed-size key material that redacts and zeroizes itself.
#[derive(Clone)]
pub struct KeyMaterial([u8; KEY_LENGTH]);

impl KeyMaterial {
    /// Constructs material from exactly 32 bytes.
    pub const fn new(bytes: [u8; KEY_LENGTH]) -> Self {
        Self(bytes)
    }

    fn bytes(&self) -> &[u8; KEY_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KeyMaterial([REDACTED])")
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Provider abstraction. KMS integrations implement this without exporting
/// credentials through configuration or debug output.
pub trait KeyProvider: Send + Sync {
    fn descriptor(
        &self,
        purpose: KeyPurpose,
        version: u64,
    ) -> Result<KeyDescriptor, ProtectionError>;
    fn load(&self, purpose: KeyPurpose, version: u64) -> Result<KeyMaterial, ProtectionError>;
}

/// Purpose-aware envelope runtime shared by storage subsystems.
#[derive(Clone)]
pub struct ProtectionRuntime {
    provider: Arc<dyn KeyProvider>,
    write_keys: std::collections::BTreeMap<KeyPurpose, u64>,
    cluster_id: String,
    node_id: String,
}

impl fmt::Debug for ProtectionRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtectionRuntime")
            .field("write_keys", &self.write_keys)
            .field("cluster_id", &self.cluster_id)
            .field("node_id", &self.node_id)
            .field("provider", &"[REDACTED]")
            .finish()
    }
}

impl ProtectionRuntime {
    /// Builds a runtime only when each configured write key is active.
    pub fn new(
        provider: Arc<dyn KeyProvider>,
        write_keys: impl IntoIterator<Item = (KeyPurpose, u64)>,
        cluster_id: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Result<Self, ProtectionError> {
        let write_keys = write_keys
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>();
        if write_keys.is_empty() {
            return Err(ProtectionError::InvalidConfiguration);
        }
        for (purpose, version) in &write_keys {
            let descriptor = provider.descriptor(*purpose, *version)?;
            descriptor.validate()?;
            if descriptor.state != KeyState::ActiveWrite {
                return Err(ProtectionError::KeyUnavailable);
            }
            drop(provider.load(*purpose, *version)?);
        }
        let cluster_id = cluster_id.into();
        let node_id = node_id.into();
        if cluster_id.is_empty() || node_id.is_empty() {
            return Err(ProtectionError::InvalidConfiguration);
        }
        Ok(Self {
            provider,
            write_keys,
            cluster_id,
            node_id,
        })
    }

    /// Authenticates and encrypts one artifact, returning a serialized envelope.
    pub fn protect(
        &self,
        purpose: KeyPurpose,
        kind: impl Into<String>,
        generation: u64,
        scope: impl Into<String>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtectionError> {
        self.protect_with_node_binding(purpose, kind, generation, scope, plaintext, &self.node_id)
    }

    /// Authenticates and encrypts an artifact that may move between members
    /// of the same cluster, such as a replicated logical backup.
    pub fn protect_cluster_scoped(
        &self,
        purpose: KeyPurpose,
        kind: impl Into<String>,
        generation: u64,
        scope: impl Into<String>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtectionError> {
        self.protect_with_node_binding(
            purpose,
            kind,
            generation,
            scope,
            plaintext,
            CLUSTER_SCOPED_NODE_BINDING,
        )
    }

    fn protect_with_node_binding(
        &self,
        purpose: KeyPurpose,
        kind: impl Into<String>,
        generation: u64,
        scope: impl Into<String>,
        plaintext: &[u8],
        node_binding: &str,
    ) -> Result<Vec<u8>, ProtectionError> {
        let version = self
            .write_keys
            .get(&purpose)
            .copied()
            .ok_or(ProtectionError::KeyUnavailable)?;
        let descriptor = self.provider.descriptor(purpose, version)?;
        let material = self.provider.load(purpose, version)?;
        let context = ArtifactContext {
            kind: kind.into(),
            cluster_id: self.cluster_id.clone(),
            node_id: node_binding.to_string(),
            generation,
            scope: scope.into(),
        };
        let envelope = ProtectedEnvelope::protect(plaintext, &descriptor, &material, &context)?;
        zeta4g_codec::serialize(&envelope).map_err(|_| ProtectionError::AuthenticationFailed)
    }

    /// Deserializes, authenticates and decrypts one artifact.
    pub fn unprotect(
        &self,
        purpose: KeyPurpose,
        kind: impl Into<String>,
        generation: u64,
        scope: impl Into<String>,
        envelope_bytes: &[u8],
    ) -> Result<Vec<u8>, ProtectionError> {
        self.unprotect_with_node_binding(
            purpose,
            kind,
            generation,
            scope,
            envelope_bytes,
            &self.node_id,
        )
    }

    /// Authenticates and decrypts an artifact created by any member of this
    /// cluster through [`Self::protect_cluster_scoped`].
    pub fn unprotect_cluster_scoped(
        &self,
        purpose: KeyPurpose,
        kind: impl Into<String>,
        generation: u64,
        scope: impl Into<String>,
        envelope_bytes: &[u8],
    ) -> Result<Vec<u8>, ProtectionError> {
        self.unprotect_with_node_binding(
            purpose,
            kind,
            generation,
            scope,
            envelope_bytes,
            CLUSTER_SCOPED_NODE_BINDING,
        )
    }

    fn unprotect_with_node_binding(
        &self,
        purpose: KeyPurpose,
        kind: impl Into<String>,
        generation: u64,
        scope: impl Into<String>,
        envelope_bytes: &[u8],
        node_binding: &str,
    ) -> Result<Vec<u8>, ProtectionError> {
        let envelope: ProtectedEnvelope = zeta4g_codec::deserialize(envelope_bytes)
            .map_err(|_| ProtectionError::AuthenticationFailed)?;
        if envelope.purpose != purpose {
            return Err(ProtectionError::KeyMismatch);
        }
        let descriptor = self.provider.descriptor(purpose, envelope.key_version)?;
        let material = self.provider.load(purpose, envelope.key_version)?;
        let context = ArtifactContext {
            kind: kind.into(),
            cluster_id: self.cluster_id.clone(),
            node_id: node_binding.to_string(),
            generation,
            scope: scope.into(),
        };
        envelope.unprotect(&descriptor, &material, &context)
    }

    /// Returns the active write version without exposing material.
    pub fn write_version(&self, purpose: KeyPurpose) -> Result<u64, ProtectionError> {
        self.write_keys
            .get(&purpose)
            .copied()
            .ok_or(ProtectionError::KeyUnavailable)
    }

    /// Returns non-secret metadata for the active write key of one purpose.
    pub fn write_descriptor(&self, purpose: KeyPurpose) -> Result<KeyDescriptor, ProtectionError> {
        let version = self.write_version(purpose)?;
        self.provider.descriptor(purpose, version)
    }

    /// Loads a dedicated audit seal key without exposing its bytes to callers.
    pub fn audit_seal_write_key(&self) -> Result<(KeyDescriptor, AuditSealKey), ProtectionError> {
        let version = self.write_version(KeyPurpose::AuditSeal)?;
        self.audit_seal_key(version)
    }

    /// Loads an active or readable historical audit seal key for verification.
    pub fn audit_seal_key(
        &self,
        version: u64,
    ) -> Result<(KeyDescriptor, AuditSealKey), ProtectionError> {
        let descriptor = self.provider.descriptor(KeyPurpose::AuditSeal, version)?;
        descriptor.validate()?;
        if matches!(
            descriptor.state,
            KeyState::Retired | KeyState::Compromised | KeyState::Prepared
        ) {
            return Err(ProtectionError::KeyUnavailable);
        }
        let material = self.provider.load(KeyPurpose::AuditSeal, version)?;
        Ok((descriptor, AuditSealKey::new(*material.bytes())))
    }
}

/// One file-projected key. The file must be regular, non-symlink and owner-only.
#[derive(Debug, Clone)]
pub struct FileKeyProvider {
    descriptor: KeyDescriptor,
    path: PathBuf,
}

impl FileKeyProvider {
    pub fn new(
        descriptor: KeyDescriptor,
        path: impl Into<PathBuf>,
    ) -> Result<Self, ProtectionError> {
        descriptor.validate()?;
        Ok(Self {
            descriptor,
            path: path.into(),
        })
    }
}

impl KeyProvider for FileKeyProvider {
    fn descriptor(
        &self,
        purpose: KeyPurpose,
        version: u64,
    ) -> Result<KeyDescriptor, ProtectionError> {
        if self.descriptor.purpose != purpose || self.descriptor.version != version {
            return Err(ProtectionError::KeyMismatch);
        }
        Ok(self.descriptor.clone())
    }

    fn load(&self, purpose: KeyPurpose, version: u64) -> Result<KeyMaterial, ProtectionError> {
        let descriptor = self.descriptor(purpose, version)?;
        if !matches!(descriptor.state, KeyState::ActiveWrite | KeyState::Readable) {
            return Err(ProtectionError::KeyUnavailable);
        }
        read_owner_only_key(&self.path)
    }
}

/// One purpose/version projected from an owner-only file.
#[derive(Debug, Clone)]
pub struct ProjectedKey {
    pub descriptor: KeyDescriptor,
    pub path: PathBuf,
}

/// Purpose-separated file projection used by production container runtimes.
///
/// Each purpose/version is resolved independently. A missing version never
/// falls back to another key or to plaintext.
#[derive(Debug, Clone)]
pub struct ProjectedKeyProvider {
    keys: std::collections::BTreeMap<(KeyPurpose, u64), ProjectedKey>,
}

impl ProjectedKeyProvider {
    pub fn new(keys: impl IntoIterator<Item = ProjectedKey>) -> Result<Self, ProtectionError> {
        let mut indexed = std::collections::BTreeMap::new();
        for key in keys {
            key.descriptor.validate()?;
            if !matches!(
                key.descriptor.state,
                KeyState::ActiveWrite | KeyState::Readable
            ) {
                return Err(ProtectionError::InvalidConfiguration);
            }
            let identity = (key.descriptor.purpose, key.descriptor.version);
            if indexed.insert(identity, key).is_some() {
                return Err(ProtectionError::InvalidConfiguration);
            }
        }
        if indexed.is_empty() {
            return Err(ProtectionError::InvalidConfiguration);
        }
        let mut material_fingerprints = std::collections::BTreeSet::new();
        for key in indexed.values() {
            let material = read_owner_only_key(&key.path)?;
            let fingerprint: [u8; 32] = Sha256::digest(material.bytes()).into();
            if !material_fingerprints.insert(fingerprint) {
                return Err(ProtectionError::InvalidConfiguration);
            }
        }
        Ok(Self { keys: indexed })
    }

    fn key(&self, purpose: KeyPurpose, version: u64) -> Result<&ProjectedKey, ProtectionError> {
        self.keys
            .get(&(purpose, version))
            .ok_or(ProtectionError::KeyMismatch)
    }
}

impl KeyProvider for ProjectedKeyProvider {
    fn descriptor(
        &self,
        purpose: KeyPurpose,
        version: u64,
    ) -> Result<KeyDescriptor, ProtectionError> {
        Ok(self.key(purpose, version)?.descriptor.clone())
    }

    fn load(&self, purpose: KeyPurpose, version: u64) -> Result<KeyMaterial, ProtectionError> {
        let key = self.key(purpose, version)?;
        if !matches!(
            key.descriptor.state,
            KeyState::ActiveWrite | KeyState::Readable
        ) {
            return Err(ProtectionError::KeyUnavailable);
        }
        read_owner_only_key(&key.path)
    }
}

/// In-memory provider intended for explicit local-test and unit-test assembly.
#[derive(Clone)]
pub struct MemoryKeyProvider {
    descriptor: KeyDescriptor,
    material: KeyMaterial,
}

impl MemoryKeyProvider {
    pub fn new(descriptor: KeyDescriptor, material: KeyMaterial) -> Result<Self, ProtectionError> {
        descriptor.validate()?;
        Ok(Self {
            descriptor,
            material,
        })
    }
}

impl fmt::Debug for MemoryKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryKeyProvider")
            .field("descriptor", &self.descriptor)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl KeyProvider for MemoryKeyProvider {
    fn descriptor(
        &self,
        purpose: KeyPurpose,
        version: u64,
    ) -> Result<KeyDescriptor, ProtectionError> {
        if self.descriptor.purpose != purpose || self.descriptor.version != version {
            return Err(ProtectionError::KeyMismatch);
        }
        Ok(self.descriptor.clone())
    }

    fn load(&self, purpose: KeyPurpose, version: u64) -> Result<KeyMaterial, ProtectionError> {
        let descriptor = self.descriptor(purpose, version)?;
        if !matches!(descriptor.state, KeyState::ActiveWrite | KeyState::Readable) {
            return Err(ProtectionError::KeyUnavailable);
        }
        Ok(self.material.clone())
    }
}

/// Artifact context authenticated as AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactContext {
    pub kind: String,
    pub cluster_id: String,
    pub node_id: String,
    pub generation: u64,
    pub scope: String,
}

impl ArtifactContext {
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_bytes(&mut bytes, b"zeta4g-protected-context-v1");
        push_string(&mut bytes, &self.kind);
        push_string(&mut bytes, &self.cluster_id);
        push_string(&mut bytes, &self.node_id);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        push_string(&mut bytes, &self.scope);
        bytes
    }
}

/// Authenticated ciphertext and non-secret key metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedEnvelope {
    pub version: u16,
    pub algorithm: String,
    pub purpose: KeyPurpose,
    pub key_id: String,
    pub key_version: u64,
    pub nonce: [u8; NONCE_LENGTH],
    pub aad_digest: [u8; 32],
    pub ciphertext: Vec<u8>,
}

impl ProtectedEnvelope {
    /// Encrypts bytes with the active-write key for the requested purpose.
    pub fn protect(
        plaintext: &[u8],
        descriptor: &KeyDescriptor,
        material: &KeyMaterial,
        context: &ArtifactContext,
    ) -> Result<Self, ProtectionError> {
        descriptor.validate()?;
        if descriptor.state != KeyState::ActiveWrite {
            return Err(ProtectionError::KeyUnavailable);
        }
        let aad = context.canonical_bytes();
        let aad_digest: [u8; 32] = Sha256::digest(&aad).into();
        let mut nonce = [0_u8; NONCE_LENGTH];
        rand::rng().fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(material.bytes())
            .map_err(|_| ProtectionError::InvalidConfiguration)?;
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ProtectionError::AuthenticationFailed)?;
        Ok(Self {
            version: PROTECTED_ENVELOPE_VERSION,
            algorithm: AES_256_GCM_ALGORITHM.to_string(),
            purpose: descriptor.purpose,
            key_id: descriptor.key_id.clone(),
            key_version: descriptor.version,
            nonce,
            aad_digest,
            ciphertext,
        })
    }

    /// Authenticates and decrypts bytes. Metadata mismatch fails before use.
    pub fn unprotect(
        &self,
        descriptor: &KeyDescriptor,
        material: &KeyMaterial,
        context: &ArtifactContext,
    ) -> Result<Vec<u8>, ProtectionError> {
        if self.version != PROTECTED_ENVELOPE_VERSION || self.algorithm != AES_256_GCM_ALGORITHM {
            return Err(ProtectionError::UnsupportedEnvelope);
        }
        descriptor.validate()?;
        if self.purpose != descriptor.purpose
            || self.key_id != descriptor.key_id
            || self.key_version != descriptor.version
            || !matches!(descriptor.state, KeyState::ActiveWrite | KeyState::Readable)
        {
            return Err(ProtectionError::KeyMismatch);
        }
        let aad = context.canonical_bytes();
        let aad_digest: [u8; 32] = Sha256::digest(&aad).into();
        if self.aad_digest != aad_digest {
            return Err(ProtectionError::AuthenticationFailed);
        }
        let cipher = Aes256Gcm::new_from_slice(material.bytes())
            .map_err(|_| ProtectionError::InvalidConfiguration)?;
        cipher
            .decrypt(
                &Nonce::from(self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| ProtectionError::AuthenticationFailed)
    }
}

/// Production protected-volume marker policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedVolumePolicy {
    pub root: PathBuf,
    pub expected_identity: String,
}

impl ProtectedVolumePolicy {
    /// Verifies an owner-only root and marker before callers create runtime data.
    pub fn verify(&self) -> Result<(), ProtectionError> {
        if !self.root.is_absolute() || self.expected_identity.is_empty() {
            return Err(ProtectionError::InvalidConfiguration);
        }
        validate_owner_only_directory(&self.root)?;
        let marker = self.root.join(".zeta4g-protected-volume");
        let mut file = open_owner_only_regular_file(&marker)?;
        let mut identity = String::new();
        file.read_to_string(&mut identity)?;
        if identity.trim() != self.expected_identity {
            return Err(ProtectionError::VolumeMismatch);
        }
        Ok(())
    }

    /// Ensures a configured runtime path remains under this protected root.
    pub fn verify_path(&self, path: &Path) -> Result<(), ProtectionError> {
        if !path.is_absolute() {
            return Err(ProtectionError::PathPolicy);
        }
        let configured_root = normalize_absolute(&self.root)?;
        let normalized = normalize_absolute(path)?;
        let relative = normalized
            .strip_prefix(&configured_root)
            .map_err(|_| ProtectionError::PathPolicy)?;
        let mut current = std::fs::canonicalize(&self.root)?;
        for component in relative.components() {
            current.push(component.as_os_str());
            match std::fs::symlink_metadata(&current) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                        return Err(ProtectionError::PathPolicy);
                    }
                    validate_owner_only_metadata(&metadata, true)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error) => return Err(ProtectionError::Storage(error)),
            }
        }
        Ok(())
    }
}

/// Creates an owner-only directory or validates an existing one.
pub fn ensure_owner_only_directory(path: &Path) -> Result<(), ProtectionError> {
    if !path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(path)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(path)?;
    }
    validate_owner_only_directory(path)
}

/// Creates an empty owner-only regular file or validates an existing file.
///
/// Storage engines call this before opening their database so there is no
/// create-with-umask window that can expose the file.
pub fn prepare_owner_only_file(path: &Path) -> Result<(), ProtectionError> {
    let parent = path.parent().ok_or(ProtectionError::PathPolicy)?;
    validate_owner_only_directory(parent)?;
    if path.exists() {
        let file = open_owner_only_regular_file(path)?;
        file.sync_all()?;
        return Ok(());
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    file.sync_all()?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Atomically publishes owner-only bytes inside one protected directory.
pub fn atomic_write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), ProtectionError> {
    let parent = path.parent().ok_or(ProtectionError::PathPolicy)?;
    validate_owner_only_directory(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(ProtectionError::PathPolicy)?;
    let staging = parent.join(format!(".{file_name}.staging"));
    if staging.exists() {
        return Err(ProtectionError::PathPolicy);
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&staging)?;
    let write_result = (|| -> Result<(), ProtectionError> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&staging, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _cleanup_result = std::fs::remove_file(&staging);
    }
    write_result
}

fn read_owner_only_key(path: &Path) -> Result<KeyMaterial, ProtectionError> {
    let mut file = open_owner_only_regular_file(path)?;
    let mut material = [0_u8; KEY_LENGTH];
    file.read_exact(&mut material)?;
    let mut extra = [0_u8; 1];
    if file.read(&mut extra)? != 0 {
        material.zeroize();
        return Err(ProtectionError::KeyUnavailable);
    }
    Ok(KeyMaterial::new(material))
}

fn open_owner_only_regular_file(path: &Path) -> Result<File, ProtectionError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(ProtectionError::PathPolicy);
    }
    validate_owner_only_metadata(&metadata, false)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc_nofollow());
    }
    options.open(path).map_err(ProtectionError::Storage)
}

fn validate_owner_only_directory(path: &Path) -> Result<(), ProtectionError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(ProtectionError::PathPolicy);
    }
    validate_owner_only_metadata(&metadata, true)
}

fn normalize_absolute(path: &Path) -> Result<PathBuf, ProtectionError> {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::Normal(value) => normalized.push(value),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(ProtectionError::PathPolicy);
                }
            }
        }
    }
    if !normalized.is_absolute() {
        return Err(ProtectionError::PathPolicy);
    }
    Ok(normalized)
}

#[cfg(target_os = "linux")]
fn validate_owner_only_metadata(
    metadata: &std::fs::Metadata,
    directory: bool,
) -> Result<(), ProtectionError> {
    use std::os::unix::fs::MetadataExt;
    let expected = if directory { 0o700 } else { 0o600 };
    let process_metadata = std::fs::metadata("/proc/self")?;
    if metadata.mode() & 0o777 != expected
        || metadata.uid() != process_metadata.uid()
        || (!directory && metadata.nlink() != 1)
    {
        return Err(ProtectionError::PathPolicy);
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn validate_owner_only_metadata(
    metadata: &std::fs::Metadata,
    directory: bool,
) -> Result<(), ProtectionError> {
    use std::os::unix::fs::MetadataExt;
    let expected = if directory { 0o700 } else { 0o600 };
    if metadata.mode() & 0o777 != expected {
        return Err(ProtectionError::PathPolicy);
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_owner_only_metadata(
    _metadata: &std::fs::Metadata,
    _directory: bool,
) -> Result<(), ProtectionError> {
    Ok(())
}

#[cfg(target_os = "linux")]
const fn libc_nofollow() -> i32 {
    // Linux O_NOFOLLOW. This project deploys its Unix builds on Linux.
    0o00400000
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

    fn descriptor(purpose: KeyPurpose, state: KeyState) -> KeyDescriptor {
        KeyDescriptor {
            purpose,
            key_id: "protection.primary".to_string(),
            version: 1,
            state,
        }
    }

    fn context() -> ArtifactContext {
        ArtifactContext {
            kind: "raft-snapshot".to_string(),
            cluster_id: "cluster.test".to_string(),
            node_id: "node.test".to_string(),
            generation: 7,
            scope: "index.42.term.3".to_string(),
        }
    }

    #[test]
    fn round_trip_and_metadata_binding() -> Result<(), ProtectionError> {
        let key = KeyMaterial::new([4; KEY_LENGTH]);
        let descriptor = descriptor(KeyPurpose::Snapshot, KeyState::ActiveWrite);
        let envelope =
            ProtectedEnvelope::protect(b"protected state", &descriptor, &key, &context())?;
        assert_eq!(
            envelope.unprotect(&descriptor, &key, &context())?,
            b"protected state"
        );
        let mut wrong_context = context();
        wrong_context.generation = 8;
        assert_eq!(
            envelope.unprotect(&descriptor, &key, &wrong_context),
            Err(ProtectionError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn rejects_ciphertext_mutation_and_wrong_key() -> Result<(), ProtectionError> {
        let key = KeyMaterial::new([4; KEY_LENGTH]);
        let descriptor = descriptor(KeyPurpose::Backup, KeyState::ActiveWrite);
        let mut envelope =
            ProtectedEnvelope::protect(b"protected state", &descriptor, &key, &context())?;
        let first = envelope
            .ciphertext
            .first_mut()
            .ok_or(ProtectionError::AuthenticationFailed)?;
        *first ^= 1;
        assert_eq!(
            envelope.unprotect(&descriptor, &key, &context()),
            Err(ProtectionError::AuthenticationFailed)
        );

        let envelope =
            ProtectedEnvelope::protect(b"protected state", &descriptor, &key, &context())?;
        assert_eq!(
            envelope.unprotect(&descriptor, &KeyMaterial::new([5; KEY_LENGTH]), &context()),
            Err(ProtectionError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn refuses_non_writable_key_states() {
        let key = KeyMaterial::new([4; KEY_LENGTH]);
        for state in [
            KeyState::Prepared,
            KeyState::Readable,
            KeyState::Retired,
            KeyState::Compromised,
        ] {
            assert_eq!(
                ProtectedEnvelope::protect(
                    b"protected state",
                    &descriptor(KeyPurpose::Wal, state),
                    &key,
                    &context()
                ),
                Err(ProtectionError::KeyUnavailable)
            );
        }
        let active = descriptor(KeyPurpose::Wal, KeyState::ActiveWrite);
        let envelope = ProtectedEnvelope::protect(b"protected state", &active, &key, &context())
            .map_err(|_| ())
            .ok();
        assert!(envelope.is_some());
        if let Some(envelope) = envelope {
            assert_eq!(
                envelope.unprotect(
                    &descriptor(KeyPurpose::Wal, KeyState::Prepared),
                    &key,
                    &context()
                ),
                Err(ProtectionError::KeyMismatch)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_provider_requires_owner_only_exact_material() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let key_path = directory.path().join("key");
        atomic_write_owner_only(&key_path, &[9; KEY_LENGTH])?;
        let provider = FileKeyProvider::new(
            descriptor(KeyPurpose::Wal, KeyState::ActiveWrite),
            key_path.clone(),
        )?;
        let material = provider.load(KeyPurpose::Wal, 1)?;
        assert_eq!(material.bytes(), &[9; KEY_LENGTH]);

        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))?;
        assert!(matches!(
            provider.load(KeyPurpose::Wal, 1),
            Err(ProtectionError::PathPolicy)
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn projected_provider_keeps_purposes_separate() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let wal_path = directory.path().join("wal.key");
        let snapshot_path = directory.path().join("snapshot.key");
        atomic_write_owner_only(&wal_path, &[3; KEY_LENGTH])?;
        atomic_write_owner_only(&snapshot_path, &[7; KEY_LENGTH])?;
        let provider = ProjectedKeyProvider::new([
            ProjectedKey {
                descriptor: descriptor(KeyPurpose::Wal, KeyState::ActiveWrite),
                path: wal_path,
            },
            ProjectedKey {
                descriptor: KeyDescriptor {
                    purpose: KeyPurpose::Snapshot,
                    key_id: "snapshot.primary".to_string(),
                    version: 2,
                    state: KeyState::ActiveWrite,
                },
                path: snapshot_path,
            },
        ])?;

        assert_eq!(provider.load(KeyPurpose::Wal, 1)?.bytes(), &[3; KEY_LENGTH]);
        assert_eq!(
            provider.load(KeyPurpose::Snapshot, 2)?.bytes(),
            &[7; KEY_LENGTH]
        );
        assert!(matches!(
            provider.load(KeyPurpose::Backup, 1),
            Err(ProtectionError::KeyMismatch)
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn projected_provider_rejects_reused_material_across_purposes()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let wal_path = directory.path().join("wal.key");
        let snapshot_path = directory.path().join("snapshot.key");
        atomic_write_owner_only(&wal_path, &[3; KEY_LENGTH])?;
        atomic_write_owner_only(&snapshot_path, &[3; KEY_LENGTH])?;

        assert!(matches!(
            ProjectedKeyProvider::new([
                ProjectedKey {
                    descriptor: descriptor(KeyPurpose::Wal, KeyState::ActiveWrite),
                    path: wal_path,
                },
                ProjectedKey {
                    descriptor: KeyDescriptor {
                        purpose: KeyPurpose::Snapshot,
                        key_id: "snapshot.primary".to_string(),
                        version: 1,
                        state: KeyState::ActiveWrite,
                    },
                    path: snapshot_path,
                },
            ]),
            Err(ProtectionError::InvalidConfiguration)
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn projected_provider_preflights_historical_keys_and_rejects_hard_links()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let active_path = directory.path().join("active.key");
        atomic_write_owner_only(&active_path, &[3; KEY_LENGTH])?;
        let missing_path = directory.path().join("missing.key");
        assert!(
            ProjectedKeyProvider::new([
                ProjectedKey {
                    descriptor: descriptor(KeyPurpose::Backup, KeyState::ActiveWrite),
                    path: active_path.clone(),
                },
                ProjectedKey {
                    descriptor: KeyDescriptor {
                        purpose: KeyPurpose::Backup,
                        key_id: "protection.previous".to_string(),
                        version: 2,
                        state: KeyState::Readable,
                    },
                    path: missing_path,
                },
            ])
            .is_err()
        );

        let hard_link = directory.path().join("hard-link.key");
        std::fs::hard_link(&active_path, &hard_link)?;
        assert!(read_owner_only_key(&active_path).is_err());
        assert!(read_owner_only_key(&hard_link).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn volume_policy_rejects_paths_outside_root() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let root = directory.path().join("protected");
        std::fs::create_dir(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        atomic_write_owner_only(&root.join(".zeta4g-protected-volume"), b"volume.test\n")?;
        let policy = ProtectedVolumePolicy {
            root: root.clone(),
            expected_identity: "volume.test".to_string(),
        };

        policy.verify()?;
        policy.verify_path(&root.join("data"))?;
        assert!(matches!(
            policy.verify_path(&directory.path().join("outside")),
            Err(ProtectionError::PathPolicy)
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn volume_policy_rejects_symlinked_existing_ancestor() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let root = directory.path().join("protected");
        let outside = directory.path().join("outside");
        std::fs::create_dir(&root)?;
        std::fs::create_dir(&outside)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700))?;
        atomic_write_owner_only(&root.join(".zeta4g-protected-volume"), b"volume.test\n")?;
        std::os::unix::fs::symlink(&outside, root.join("redirect"))?;
        let policy = ProtectedVolumePolicy {
            root: root.clone(),
            expected_identity: "volume.test".to_string(),
        };

        assert!(matches!(
            policy.verify_path(&root.join("redirect/data")),
            Err(ProtectionError::PathPolicy)
        ));
        assert!(!outside.join("data").exists());
        Ok(())
    }
}
