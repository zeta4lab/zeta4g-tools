//! 보안 유틸리티 모듈
//!
//! SSRF 방지, URL 검증, 경로 탐색 방지 등 보안 관련 유틸리티를 제공합니다.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};

/// Return whether an address is globally routable for an untrusted outbound request.
///
/// Rust's stable `IpAddr` predicates intentionally expose individual address classes rather than
/// one portable `is_global` contract. Keeping the complete deny list here prevents URL, Git, and
/// future network sources from drifting into different SSRF policies.
pub fn is_public_network_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    if matches!(address.octets(), [192, 0, 0, 9 | 10]) {
        return true;
    }
    let blocked = [
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 0, 0, 0), 24),
        (Ipv4Addr::new(192, 0, 2, 0), 24),
        (Ipv4Addr::new(192, 88, 99, 0), 24),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
        (Ipv4Addr::new(203, 0, 113, 0), 24),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    !blocked
        .into_iter()
        .any(|(network, prefix)| ipv4_in_prefix(address, network, prefix))
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let blocked = [
        (Ipv6Addr::UNSPECIFIED, 96),
        (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
        (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
        (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
        (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
        (Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    !blocked
        .into_iter()
        .any(|(network, prefix)| ipv6_in_prefix(address, network, prefix))
}

fn ipv4_in_prefix(address: Ipv4Addr, network: Ipv4Addr, prefix: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    u32::from(address) & mask == u32::from(network) & mask
}

fn ipv6_in_prefix(address: Ipv6Addr, network: Ipv6Addr, prefix: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    u128::from(address) & mask == u128::from(network) & mask
}

/// URL 검증 결과
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlValidationError {
    /// 잘못된 URL 형식
    InvalidFormat(String),
    /// 허용되지 않는 프로토콜
    DisallowedScheme(String),
    /// 차단된 호스트 (내부 네트워크)
    BlockedHost(String),
    /// DNS 해석 실패
    DnsResolutionFailed(String),
    /// 차단된 IP 주소
    BlockedIpAddress(String),
}

impl std::fmt::Display for UrlValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidFormat(msg) => write!(f, "Invalid URL format: {}", msg),
            Self::DisallowedScheme(scheme) => write!(f, "Disallowed scheme: {}", scheme),
            Self::BlockedHost(host) => write!(f, "Blocked host (internal network): {}", host),
            Self::DnsResolutionFailed(host) => write!(f, "DNS resolution failed for: {}", host),
            Self::BlockedIpAddress(ip) => write!(f, "Blocked IP address: {}", ip),
        }
    }
}

impl std::error::Error for UrlValidationError {}

/// SSRF 방지를 위한 URL 검증 옵션
#[derive(Debug, Clone)]
pub struct UrlValidationOptions {
    /// 허용되는 스키마 (기본: http, https)
    pub allowed_schemes: Vec<String>,
    /// 사설 IP 대역 차단 여부
    pub block_private_ips: bool,
    /// 루프백 주소 차단 여부
    pub block_loopback: bool,
    /// 링크-로컬 주소 차단 여부 (169.254.x.x, AWS 메타데이터 등)
    pub block_link_local: bool,
    /// 클라우드 메타데이터 엔드포인트 차단 여부
    pub block_cloud_metadata: bool,
    /// DNS 해석 후 IP 검증 여부
    pub resolve_dns: bool,
    /// 차단할 추가 호스트 패턴
    pub blocked_hosts: Vec<String>,
}

impl Default for UrlValidationOptions {
    fn default() -> Self {
        Self {
            allowed_schemes: vec!["http".to_string(), "https".to_string()],
            block_private_ips: true,
            block_loopback: true,
            block_link_local: true,
            block_cloud_metadata: true,
            resolve_dns: true,
            blocked_hosts: Vec::new(),
        }
    }
}

impl UrlValidationOptions {
    /// 새 옵션 생성 (기본값)
    pub fn new() -> Self {
        Self::default()
    }

    /// 사설 IP 차단 설정
    pub fn with_block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
    }

    /// DNS 해석 설정
    pub fn with_resolve_dns(mut self, resolve: bool) -> Self {
        self.resolve_dns = resolve;
        self
    }

    /// 추가 차단 호스트 설정
    pub fn with_blocked_hosts(mut self, hosts: Vec<String>) -> Self {
        self.blocked_hosts = hosts;
        self
    }
}

/// SSRF 방지를 위한 URL 검증기
pub struct UrlValidator {
    options: UrlValidationOptions,
}

impl Default for UrlValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl UrlValidator {
    /// 기본 옵션으로 검증기 생성
    pub fn new() -> Self {
        Self {
            options: UrlValidationOptions::default(),
        }
    }

    /// 사용자 정의 옵션으로 검증기 생성
    pub fn with_options(options: UrlValidationOptions) -> Self {
        Self { options }
    }

    /// URL SSRF 검증 수행
    ///
    /// 성공 시 정규화된 URL 반환, 실패 시 에러 반환
    pub fn validate(&self, url: &str) -> Result<String, UrlValidationError> {
        // 1. URL 파싱
        let parsed =
            url::Url::parse(url).map_err(|e| UrlValidationError::InvalidFormat(e.to_string()))?;

        // 2. 스키마 검증
        let scheme = parsed.scheme();
        if !self.options.allowed_schemes.contains(&scheme.to_string()) {
            return Err(UrlValidationError::DisallowedScheme(scheme.to_string()));
        }

        // 3. 호스트 추출
        let host = parsed
            .host_str()
            .ok_or_else(|| UrlValidationError::InvalidFormat("No host in URL".to_string()))?;

        // 4. 명시적 차단 호스트 검사
        if self.is_blocked_host(host) {
            return Err(UrlValidationError::BlockedHost(host.to_string()));
        }

        // 5. 클라우드 메타데이터 엔드포인트 검사
        if self.options.block_cloud_metadata && self.is_cloud_metadata_endpoint(host) {
            return Err(UrlValidationError::BlockedHost(format!(
                "Cloud metadata endpoint: {}",
                host
            )));
        }

        // 6. 호스트가 IP 주소인 경우 직접 검증
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.validate_ip_address(&ip)?;
        } else if self.options.resolve_dns {
            // 7. DNS 해석 후 IP 검증
            self.validate_resolved_host(host, parsed.port())?;
        }

        Ok(url.to_string())
    }

    /// IP 주소가 안전한지 검증
    fn validate_ip_address(&self, ip: &IpAddr) -> Result<(), UrlValidationError> {
        match ip {
            IpAddr::V4(ipv4) => self.validate_ipv4(ipv4),
            IpAddr::V6(ipv6) => self.validate_ipv6(ipv6),
        }
    }

    /// IPv4 주소 검증
    fn validate_ipv4(&self, ip: &Ipv4Addr) -> Result<(), UrlValidationError> {
        if self.options.block_private_ips
            && self.options.block_loopback
            && self.options.block_link_local
            && !is_public_network_address(IpAddr::V4(*ip))
        {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Non-global address: {ip}"
            )));
        }

        // 루프백 (127.0.0.0/8)
        if self.options.block_loopback && ip.is_loopback() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Loopback address: {}",
                ip
            )));
        }

        // 사설 IP 대역
        if self.options.block_private_ips && ip.is_private() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Private IP address: {}",
                ip
            )));
        }

        // 링크-로컬 (169.254.0.0/16) - AWS/GCP/Azure 메타데이터 포함
        if self.options.block_link_local && ip.is_link_local() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Link-local address: {}",
                ip
            )));
        }

        // 브로드캐스트 (255.255.255.255)
        if ip.is_broadcast() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Broadcast address: {}",
                ip
            )));
        }

        // 0.0.0.0
        if ip.is_unspecified() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Unspecified address: {}",
                ip
            )));
        }

        // 문서용 주소 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
        if ip.is_documentation() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Documentation address: {}",
                ip
            )));
        }

        Ok(())
    }

    /// IPv6 주소 검증
    fn validate_ipv6(&self, ip: &Ipv6Addr) -> Result<(), UrlValidationError> {
        if self.options.block_private_ips
            && self.options.block_loopback
            && self.options.block_link_local
            && !is_public_network_address(IpAddr::V6(*ip))
        {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Non-global address: {ip}"
            )));
        }

        // 루프백 (::1)
        if self.options.block_loopback && ip.is_loopback() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Loopback address: {}",
                ip
            )));
        }

        // 미지정 (::)
        if ip.is_unspecified() {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Unspecified address: {}",
                ip
            )));
        }

        // IPv4 매핑 IPv6 (::ffff:x.x.x.x)
        if let Some(ipv4) = ip.to_ipv4_mapped() {
            return self.validate_ipv4(&ipv4);
        }

        // 유니크 로컬 주소 (fc00::/7) - 사설 IP에 해당
        let segments = ip.segments();
        if self.options.block_private_ips && (segments[0] & 0xfe00) == 0xfc00 {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Unique local address: {}",
                ip
            )));
        }

        // 링크-로컬 (fe80::/10)
        if self.options.block_link_local && (segments[0] & 0xffc0) == 0xfe80 {
            return Err(UrlValidationError::BlockedIpAddress(format!(
                "Link-local address: {}",
                ip
            )));
        }

        Ok(())
    }

    /// DNS 해석 후 IP 검증
    fn validate_resolved_host(
        &self,
        host: &str,
        port: Option<u16>,
    ) -> Result<(), UrlValidationError> {
        let port = port.unwrap_or(80);
        let addr_str = format!("{}:{}", host, port);

        // DNS 해석
        let addrs: Vec<_> = addr_str
            .to_socket_addrs()
            .map_err(|_| UrlValidationError::DnsResolutionFailed(host.to_string()))?
            .collect();

        if addrs.is_empty() {
            return Err(UrlValidationError::DnsResolutionFailed(host.to_string()));
        }

        // 모든 해석된 IP가 안전한지 검증
        for addr in addrs {
            self.validate_ip_address(&addr.ip())?;
        }

        Ok(())
    }

    /// 호스트가 명시적으로 차단된 목록에 있는지 확인
    fn is_blocked_host(&self, host: &str) -> bool {
        let host_lower = host.to_lowercase();

        // localhost 변형 차단
        if host_lower == "localhost"
            || host_lower == "localhost.localdomain"
            || host_lower.ends_with(".localhost")
        {
            return true;
        }

        // 사용자 정의 차단 목록
        for blocked in &self.options.blocked_hosts {
            if host_lower == blocked.to_lowercase()
                || host_lower.ends_with(&format!(".{}", blocked.to_lowercase()))
            {
                return true;
            }
        }

        false
    }

    /// 클라우드 메타데이터 엔드포인트인지 확인
    fn is_cloud_metadata_endpoint(&self, host: &str) -> bool {
        let host_lower = host.to_lowercase();

        // AWS EC2 메타데이터
        if host_lower == "169.254.169.254" {
            return true;
        }

        // AWS ECS 메타데이터
        if host_lower == "169.254.170.2" {
            return true;
        }

        // GCP 메타데이터
        if host_lower == "metadata.google.internal" || host_lower == "169.254.169.254" {
            return true;
        }

        // Azure 메타데이터
        if host_lower == "169.254.169.254" {
            return true;
        }

        // Kubernetes 서비스
        if host_lower.ends_with(".svc.cluster.local") || host_lower.ends_with(".pod.cluster.local")
        {
            return true;
        }

        false
    }
}

/// 간편한 URL 검증 함수 (기본 옵션 사용)
pub fn validate_url_for_ssrf(url: &str) -> Result<String, UrlValidationError> {
    UrlValidator::new().validate(url)
}

// =============================================================================
// Path Traversal Prevention
// =============================================================================

/// 경로 검증 에러
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathValidationError {
    /// 경로가 존재하지 않음
    PathNotFound(String),
    /// 경로 정규화 실패
    CanonicalizationFailed(String),
    /// 허용된 베이스 디렉토리 외부 접근 시도
    OutsideAllowedDirectory(String),
    /// 민감한 시스템 경로 접근 시도
    SensitivePathAccess(String),
    /// 심볼릭 링크를 통한 탈출 시도
    SymlinkEscape(String),
    /// 빈 경로
    EmptyPath,
}

impl std::fmt::Display for PathValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PathNotFound(path) => write!(f, "Path not found: {}", path),
            Self::CanonicalizationFailed(msg) => write!(f, "Path canonicalization failed: {}", msg),
            Self::OutsideAllowedDirectory(path) => {
                write!(f, "Path is outside allowed directory: {}", path)
            }
            Self::SensitivePathAccess(path) => {
                write!(f, "Access to sensitive system path denied: {}", path)
            }
            Self::SymlinkEscape(path) => {
                write!(f, "Symlink escape attempt detected: {}", path)
            }
            Self::EmptyPath => write!(f, "Empty path provided"),
        }
    }
}

impl std::error::Error for PathValidationError {}

/// 경로 검증 옵션
#[derive(Debug, Clone)]
pub struct PathValidationOptions {
    /// 허용된 베이스 디렉토리 목록 (비어있으면 검사 안함)
    pub allowed_base_dirs: Vec<PathBuf>,
    /// 민감한 시스템 경로 차단 여부
    pub block_sensitive_paths: bool,
    /// 심볼릭 링크 허용 여부
    pub allow_symlinks: bool,
    /// 경로 존재 여부 검사
    pub require_exists: bool,
    /// 차단할 추가 경로 패턴
    pub blocked_patterns: Vec<String>,
}

impl Default for PathValidationOptions {
    fn default() -> Self {
        Self {
            allowed_base_dirs: Vec::new(),
            block_sensitive_paths: true,
            allow_symlinks: false,
            require_exists: true,
            blocked_patterns: Vec::new(),
        }
    }
}

impl PathValidationOptions {
    /// 새 옵션 생성 (기본값)
    pub fn new() -> Self {
        Self::default()
    }

    /// 허용된 베이스 디렉토리 설정
    pub fn with_allowed_base_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.allowed_base_dirs = dirs;
        self
    }

    /// 단일 베이스 디렉토리 추가
    pub fn with_allowed_base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.allowed_base_dirs.push(dir.into());
        self
    }

    /// 민감 경로 차단 설정
    pub fn with_block_sensitive_paths(mut self, block: bool) -> Self {
        self.block_sensitive_paths = block;
        self
    }

    /// 심볼릭 링크 허용 설정
    pub fn with_allow_symlinks(mut self, allow: bool) -> Self {
        self.allow_symlinks = allow;
        self
    }

    /// 존재 여부 검사 설정
    pub fn with_require_exists(mut self, require: bool) -> Self {
        self.require_exists = require;
        self
    }

    /// 차단 패턴 추가
    pub fn with_blocked_patterns(mut self, patterns: Vec<String>) -> Self {
        self.blocked_patterns = patterns;
        self
    }
}

/// 경로 탐색 방지를 위한 경로 검증기
pub struct PathValidator {
    options: PathValidationOptions,
}

impl Default for PathValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl PathValidator {
    /// 민감한 시스템 경로 목록 (Unix)
    #[cfg(unix)]
    const SENSITIVE_PATHS: &'static [&'static str] = &[
        "/etc",
        "/var",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/local/lib",
        "/private/etc", // macOS
        "/private/var", // macOS
        "/.ssh",
        "/.gnupg",
        "/.aws",
        "/.config",
        "/.kube",
        "/.docker",
    ];

    /// 민감한 시스템 경로 목록 (Windows)
    #[cfg(windows)]
    const SENSITIVE_PATHS: &'static [&'static str] = &[
        "C:\\Windows",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
        "C:\\ProgramData",
        "C:\\Users\\Default",
        "\\.ssh",
        "\\.aws",
        "\\.kube",
        "\\.docker",
    ];

    /// 기본 옵션으로 검증기 생성
    pub fn new() -> Self {
        Self {
            options: PathValidationOptions::default(),
        }
    }

    /// 사용자 정의 옵션으로 검증기 생성
    pub fn with_options(options: PathValidationOptions) -> Self {
        Self { options }
    }

    /// 경로 검증 수행
    ///
    /// 성공 시 정규화된 경로 반환, 실패 시 에러 반환
    pub fn validate(&self, path: &str) -> Result<PathBuf, PathValidationError> {
        // 1. 빈 경로 체크
        if path.is_empty() {
            return Err(PathValidationError::EmptyPath);
        }

        let input_path = Path::new(path);

        // 2. 경로 존재 여부 체크 (옵션에 따라)
        if self.options.require_exists && !input_path.exists() {
            return Err(PathValidationError::PathNotFound(path.to_string()));
        }

        // 3. 경로 정규화 (심볼릭 링크 해석)
        let canonical_path = if self.options.require_exists {
            std::fs::canonicalize(input_path).map_err(|e| {
                PathValidationError::CanonicalizationFailed(format!("{}: {}", path, e))
            })?
        } else {
            // 존재하지 않는 경로의 경우 수동으로 정규화
            self.normalize_path(input_path)?
        };

        // 4. 심볼릭 링크 체크 (허용하지 않는 경우)
        if !self.options.allow_symlinks && self.options.require_exists && input_path.is_symlink() {
            return Err(PathValidationError::SymlinkEscape(path.to_string()));
        }

        // 5. 민감한 시스템 경로 체크
        if self.options.block_sensitive_paths {
            self.check_sensitive_path(&canonical_path)?;
        }

        // 6. 차단 패턴 체크
        self.check_blocked_patterns(&canonical_path, path)?;

        // 7. 허용된 베이스 디렉토리 체크
        if !self.options.allowed_base_dirs.is_empty() {
            self.check_allowed_base_dirs(&canonical_path)?;
        }

        Ok(canonical_path)
    }

    /// 경로 수동 정규화 (존재하지 않는 경로용)
    fn normalize_path(&self, path: &Path) -> Result<PathBuf, PathValidationError> {
        let mut components = Vec::new();
        let path_str = path.to_string_lossy();

        for component in path.components() {
            match component {
                std::path::Component::ParentDir => {
                    // ".." 발견 - 가능하면 이전 컴포넌트 제거
                    if components.is_empty() {
                        // 루트 위로 탈출 시도
                        return Err(PathValidationError::OutsideAllowedDirectory(
                            path_str.to_string(),
                        ));
                    }
                    components.pop();
                }
                std::path::Component::Normal(name) => {
                    components.push(name);
                }
                std::path::Component::RootDir => {
                    // 절대 경로 유지
                }
                std::path::Component::CurDir => {
                    // "." 무시
                }
                std::path::Component::Prefix(prefix) => {
                    // Windows 드라이브 문자 등
                    components.push(prefix.as_os_str());
                }
            }
        }

        // 경로 재구성
        let mut result = if path.is_absolute() {
            PathBuf::from("/")
        } else {
            PathBuf::new()
        };

        for component in components {
            result.push(component);
        }

        Ok(result)
    }

    /// 민감한 시스템 경로 체크
    fn check_sensitive_path(&self, path: &Path) -> Result<(), PathValidationError> {
        let path_str = path.to_string_lossy().to_lowercase();

        // 홈 디렉토리 내 민감 경로 체크
        if let Some(home) = dirs::home_dir() {
            let home_str = home.to_string_lossy().to_lowercase();
            for sensitive in Self::SENSITIVE_PATHS {
                if sensitive.starts_with("/.") || sensitive.starts_with("\\.") {
                    // 홈 디렉토리 기준 상대 경로
                    let full_sensitive = format!("{}{}", home_str, sensitive);
                    if path_str.starts_with(&full_sensitive) {
                        return Err(PathValidationError::SensitivePathAccess(
                            path.to_string_lossy().to_string(),
                        ));
                    }
                }
            }
        }

        // 절대 경로 민감 경로 체크
        for sensitive in Self::SENSITIVE_PATHS {
            if !sensitive.starts_with("/.") && !sensitive.starts_with("\\.") {
                let sensitive_lower = sensitive.to_lowercase();
                if path_str.starts_with(&sensitive_lower) {
                    return Err(PathValidationError::SensitivePathAccess(
                        path.to_string_lossy().to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// 차단 패턴 체크
    fn check_blocked_patterns(
        &self,
        canonical_path: &Path,
        original_path: &str,
    ) -> Result<(), PathValidationError> {
        let path_str = canonical_path.to_string_lossy();
        let original_lower = original_path.to_lowercase();

        for pattern in &self.options.blocked_patterns {
            let pattern_lower = pattern.to_lowercase();
            if path_str.to_lowercase().contains(&pattern_lower)
                || original_lower.contains(&pattern_lower)
            {
                return Err(PathValidationError::SensitivePathAccess(
                    original_path.to_string(),
                ));
            }
        }

        Ok(())
    }

    /// 허용된 베이스 디렉토리 체크
    fn check_allowed_base_dirs(&self, path: &Path) -> Result<(), PathValidationError> {
        for base_dir in &self.options.allowed_base_dirs {
            // 베이스 디렉토리 정규화
            let canonical_base = if base_dir.exists() {
                match std::fs::canonicalize(base_dir) {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            } else {
                base_dir.clone()
            };

            if path.starts_with(&canonical_base) {
                return Ok(());
            }
        }

        Err(PathValidationError::OutsideAllowedDirectory(
            path.to_string_lossy().to_string(),
        ))
    }
}

/// 간편한 경로 검증 함수 (기본 옵션, 존재 여부 검사)
pub fn validate_path_for_traversal(path: &str) -> Result<PathBuf, PathValidationError> {
    PathValidator::new().validate(path)
}

/// 간편한 경로 검증 함수 (허용 디렉토리 지정)
pub fn validate_path_within_directory(
    path: &str,
    allowed_dir: &Path,
) -> Result<PathBuf, PathValidationError> {
    let options = PathValidationOptions::default()
        .with_allowed_base_dir(allowed_dir)
        .with_allow_symlinks(true); // 허용 디렉토리 내에서는 심볼릭 링크 허용

    PathValidator::with_options(options).validate(path)
}

/// 간편한 경로 검증 함수 (존재 여부 검사 없이, 민감 경로만 차단)
pub fn validate_path_no_sensitive(path: &str) -> Result<PathBuf, PathValidationError> {
    let options = PathValidationOptions::default()
        .with_require_exists(false)
        .with_allow_symlinks(true);

    PathValidator::with_options(options).validate(path)
}

// =============================================================================
// Git Repository Validation
// =============================================================================

/// Git 저장소 검증 에러
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitRepoValidationError {
    /// 빈 저장소 경로/URL
    EmptyRepository,
    /// 로컬 경로 검증 실패
    LocalPathError(PathValidationError),
    /// 원격 URL 검증 실패
    RemoteUrlError(UrlValidationError),
    /// 차단된 Git 호스트
    BlockedGitHost(String),
    /// 허용되지 않는 프로토콜
    DisallowedProtocol(String),
}

impl std::fmt::Display for GitRepoValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyRepository => write!(f, "Empty repository path or URL"),
            Self::LocalPathError(e) => write!(f, "Local path validation failed: {}", e),
            Self::RemoteUrlError(e) => write!(f, "Remote URL validation failed: {}", e),
            Self::BlockedGitHost(host) => write!(f, "Blocked Git host: {}", host),
            Self::DisallowedProtocol(proto) => write!(f, "Disallowed Git protocol: {}", proto),
        }
    }
}

impl std::error::Error for GitRepoValidationError {}

impl From<PathValidationError> for GitRepoValidationError {
    fn from(e: PathValidationError) -> Self {
        Self::LocalPathError(e)
    }
}

impl From<UrlValidationError> for GitRepoValidationError {
    fn from(e: UrlValidationError) -> Self {
        Self::RemoteUrlError(e)
    }
}

/// Git 저장소 검증 옵션
#[derive(Debug, Clone)]
pub struct GitRepoValidationOptions {
    /// HTTP/HTTPS URL 허용 여부
    pub allow_http: bool,
    /// SSH URL 허용 여부 (git@, ssh://)
    pub allow_ssh: bool,
    /// 로컬 경로 허용 여부
    pub allow_local: bool,
    /// 원격 URL에 대해 SSRF 검증 수행 여부
    pub validate_remote_ssrf: bool,
    /// 로컬 경로에 대해 Path Traversal 검증 수행 여부
    pub validate_local_path: bool,
    /// 차단할 Git 호스트 목록
    pub blocked_hosts: Vec<String>,
    /// 허용된 Git 호스트 목록 (비어있으면 모든 호스트 허용)
    pub allowed_hosts: Vec<String>,
    /// 로컬 경로 허용 베이스 디렉토리
    pub allowed_local_dirs: Vec<PathBuf>,
}

impl Default for GitRepoValidationOptions {
    fn default() -> Self {
        Self {
            allow_http: true,
            allow_ssh: true,
            allow_local: true,
            validate_remote_ssrf: true,
            validate_local_path: true,
            blocked_hosts: vec![
                // 내부 네트워크 Git 서버 차단
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ],
            allowed_hosts: Vec::new(),
            allowed_local_dirs: Vec::new(),
        }
    }
}

impl GitRepoValidationOptions {
    /// 새 옵션 생성 (기본값)
    pub fn new() -> Self {
        Self::default()
    }

    /// HTTP/HTTPS 허용 설정
    pub fn with_allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// SSH 허용 설정
    pub fn with_allow_ssh(mut self, allow: bool) -> Self {
        self.allow_ssh = allow;
        self
    }

    /// 로컬 경로 허용 설정
    pub fn with_allow_local(mut self, allow: bool) -> Self {
        self.allow_local = allow;
        self
    }

    /// 차단 호스트 추가
    pub fn with_blocked_hosts(mut self, hosts: Vec<String>) -> Self {
        self.blocked_hosts = hosts;
        self
    }

    /// 허용 호스트 설정 (화이트리스트)
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = hosts;
        self
    }

    /// 로컬 허용 디렉토리 추가
    pub fn with_allowed_local_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.allowed_local_dirs.push(dir.into());
        self
    }
}

/// Git 저장소 타입
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitRepoType {
    /// 로컬 파일 시스템 경로
    Local(PathBuf),
    /// HTTP/HTTPS URL
    Http(String),
    /// SSH URL (git@ 또는 ssh://)
    Ssh(String),
}

/// Git 저장소 검증기
pub struct GitRepoValidator {
    options: GitRepoValidationOptions,
}

impl Default for GitRepoValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl GitRepoValidator {
    /// 기본 옵션으로 검증기 생성
    pub fn new() -> Self {
        Self {
            options: GitRepoValidationOptions::default(),
        }
    }

    /// 사용자 정의 옵션으로 검증기 생성
    pub fn with_options(options: GitRepoValidationOptions) -> Self {
        Self { options }
    }

    /// Git 저장소 URL/경로 검증
    ///
    /// 성공 시 검증된 저장소 타입 반환
    pub fn validate(&self, repository: &str) -> Result<GitRepoType, GitRepoValidationError> {
        if repository.is_empty() {
            return Err(GitRepoValidationError::EmptyRepository);
        }

        // 저장소 타입 판별
        if repository.starts_with("http://") || repository.starts_with("https://") {
            self.validate_http_url(repository)
        } else if repository.starts_with("git@") || repository.starts_with("ssh://") {
            self.validate_ssh_url(repository)
        } else {
            // 로컬 경로로 간주
            self.validate_local_path(repository)
        }
    }

    /// HTTP/HTTPS URL 검증
    fn validate_http_url(&self, url: &str) -> Result<GitRepoType, GitRepoValidationError> {
        if !self.options.allow_http {
            return Err(GitRepoValidationError::DisallowedProtocol(
                "HTTP/HTTPS".to_string(),
            ));
        }

        // 호스트 추출 및 검증
        let host = self.extract_host_from_url(url)?;
        self.validate_host(&host)?;

        // SSRF 검증 (옵션에 따라)
        if self.options.validate_remote_ssrf {
            UrlValidator::new().validate(url)?;
        }

        Ok(GitRepoType::Http(url.to_string()))
    }

    /// SSH URL 검증 (git@host:path 또는 ssh://host/path)
    fn validate_ssh_url(&self, url: &str) -> Result<GitRepoType, GitRepoValidationError> {
        if !self.options.allow_ssh {
            return Err(GitRepoValidationError::DisallowedProtocol(
                "SSH".to_string(),
            ));
        }

        let host = if url.starts_with("git@") {
            // git@host:path 형식
            url.strip_prefix("git@")
                .and_then(|s| s.split(':').next())
                .map(|s| s.to_string())
        } else if url.starts_with("ssh://") {
            // ssh://[user@]host/path 형식
            url.strip_prefix("ssh://").and_then(|s| {
                // user@host/path 또는 host/path
                let without_user = if s.contains('@') {
                    s.split('@').nth(1)?
                } else {
                    s
                };
                without_user.split('/').next().map(|h| {
                    // 포트 제거
                    h.split(':').next().unwrap_or(h).to_string()
                })
            })
        } else {
            None
        };

        let host = host.ok_or_else(|| {
            GitRepoValidationError::RemoteUrlError(UrlValidationError::InvalidFormat(
                "Invalid SSH URL format".to_string(),
            ))
        })?;

        self.validate_host(&host)?;

        // SSH 호스트에 대해서도 IP 검증 (내부 네트워크 차단)
        if self.options.validate_remote_ssrf {
            self.validate_ssh_host_ip(&host)?;
        }

        Ok(GitRepoType::Ssh(url.to_string()))
    }

    /// 로컬 경로 검증
    fn validate_local_path(&self, path: &str) -> Result<GitRepoType, GitRepoValidationError> {
        if !self.options.allow_local {
            return Err(GitRepoValidationError::DisallowedProtocol(
                "Local path".to_string(),
            ));
        }

        // Path Traversal 검증
        if self.options.validate_local_path {
            let path_options = if self.options.allowed_local_dirs.is_empty() {
                PathValidationOptions::default()
                    .with_require_exists(true)
                    .with_block_sensitive_paths(true)
            } else {
                PathValidationOptions::default()
                    .with_require_exists(true)
                    .with_block_sensitive_paths(true)
                    .with_allowed_base_dirs(self.options.allowed_local_dirs.clone())
            };

            let validated = PathValidator::with_options(path_options).validate(path)?;
            Ok(GitRepoType::Local(validated))
        } else {
            Ok(GitRepoType::Local(PathBuf::from(path)))
        }
    }

    /// URL에서 호스트 추출
    fn extract_host_from_url(&self, url: &str) -> Result<String, GitRepoValidationError> {
        let parsed = url::Url::parse(url).map_err(|e| {
            GitRepoValidationError::RemoteUrlError(UrlValidationError::InvalidFormat(e.to_string()))
        })?;

        parsed.host_str().map(|s| s.to_string()).ok_or_else(|| {
            GitRepoValidationError::RemoteUrlError(UrlValidationError::InvalidFormat(
                "No host in URL".to_string(),
            ))
        })
    }

    /// 호스트 검증 (차단/허용 목록)
    fn validate_host(&self, host: &str) -> Result<(), GitRepoValidationError> {
        let host_lower = host.to_lowercase();

        // 차단 목록 검사
        for blocked in &self.options.blocked_hosts {
            if host_lower == blocked.to_lowercase()
                || host_lower.ends_with(&format!(".{}", blocked.to_lowercase()))
            {
                return Err(GitRepoValidationError::BlockedGitHost(host.to_string()));
            }
        }

        // 허용 목록이 있으면 화이트리스트 검사
        if !self.options.allowed_hosts.is_empty() {
            let is_allowed = self.options.allowed_hosts.iter().any(|allowed| {
                host_lower == allowed.to_lowercase()
                    || host_lower.ends_with(&format!(".{}", allowed.to_lowercase()))
            });

            if !is_allowed {
                return Err(GitRepoValidationError::BlockedGitHost(format!(
                    "{} (not in allowed list)",
                    host
                )));
            }
        }

        Ok(())
    }

    /// SSH 호스트 IP 검증 (내부 네트워크 차단)
    fn validate_ssh_host_ip(&self, host: &str) -> Result<(), GitRepoValidationError> {
        // IP 주소인 경우 직접 검증
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.validate_ip_for_git(&ip);
        }

        // 호스트명인 경우 DNS 해석
        let addr_str = format!("{}:22", host);
        if let Ok(addrs) = addr_str.to_socket_addrs() {
            for addr in addrs {
                self.validate_ip_for_git(&addr.ip())?;
            }
        }
        // DNS 해석 실패는 허용 (외부 Git 서버일 수 있음)

        Ok(())
    }

    /// Git용 IP 주소 검증
    fn validate_ip_for_git(&self, ip: &IpAddr) -> Result<(), GitRepoValidationError> {
        match ip {
            IpAddr::V4(ipv4) => {
                if ipv4.is_loopback() || ipv4.is_private() || ipv4.is_link_local() {
                    return Err(GitRepoValidationError::BlockedGitHost(format!(
                        "Internal IP: {}",
                        ip
                    )));
                }
            }
            IpAddr::V6(ipv6) => {
                if ipv6.is_loopback() || ipv6.is_unspecified() {
                    return Err(GitRepoValidationError::BlockedGitHost(format!(
                        "Internal IP: {}",
                        ip
                    )));
                }
                // IPv4 매핑 IPv6
                if let Some(ipv4) = ipv6.to_ipv4_mapped()
                    && (ipv4.is_loopback() || ipv4.is_private() || ipv4.is_link_local())
                {
                    return Err(GitRepoValidationError::BlockedGitHost(format!(
                        "Internal IP: {}",
                        ip
                    )));
                }
            }
        }
        Ok(())
    }
}

/// 간편한 Git 저장소 검증 함수 (기본 옵션)
pub fn validate_git_repository(repository: &str) -> Result<GitRepoType, GitRepoValidationError> {
    GitRepoValidator::new().validate(repository)
}

/// 간편한 Git 저장소 검증 함수 (원격만 허용)
pub fn validate_git_repository_remote_only(
    repository: &str,
) -> Result<GitRepoType, GitRepoValidationError> {
    let options = GitRepoValidationOptions::default().with_allow_local(false);
    GitRepoValidator::with_options(options).validate(repository)
}

/// 간편한 Git 저장소 검증 함수 (허용 호스트 지정)
pub fn validate_git_repository_with_allowed_hosts(
    repository: &str,
    allowed_hosts: Vec<String>,
) -> Result<GitRepoType, GitRepoValidationError> {
    let options = GitRepoValidationOptions::default().with_allowed_hosts(allowed_hosts);
    GitRepoValidator::with_options(options).validate(repository)
}
