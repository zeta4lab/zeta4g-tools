//! 클러스터 설정 모델
//!
//! nodes.toml 파일 구조를 정의합니다.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// 클러스터 설정
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterConfig {
    /// 클러스터 메타데이터
    pub cluster: ClusterMeta,
    /// 노드 목록
    pub nodes: Vec<NodeConfig>,
    /// 시작 옵션
    #[serde(default)]
    pub startup: StartupConfig,
    /// 종료 옵션
    #[serde(default)]
    pub shutdown: ShutdownConfig,
}

/// 클러스터 메타데이터
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterMeta {
    /// 클러스터 이름
    pub name: String,
    /// 에디션 (ha, gx)
    #[serde(default = "default_edition")]
    pub edition: String,
}

fn default_edition() -> String {
    "ha".to_string()
}

/// 노드 설정
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// 노드 ID
    pub id: String,
    /// 호스트
    #[serde(default = "default_host")]
    pub host: String,
    /// 홈 디렉토리
    pub home_dir: String,
    /// HTTP 포트
    pub http_port: u16,
    /// Bolt 포트
    pub bolt_port: u16,
    /// gRPC 포트
    pub grpc_port: u16,
    /// Raft 포트
    pub raft_port: u16,
    /// 추가 환경변수
    #[serde(default)]
    pub env: HashMap<String, String>,
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

impl NodeConfig {
    /// 다른 노드들의 peers 문자열 생성
    ///
    /// 형식: "node_id=host:raft_port:grpc_port"
    /// 예: "node2=127.0.0.1:17001:9146,node3=127.0.0.1:17002:9246"
    ///
    /// gRPC 포트는 쿼리 포워딩에 사용됩니다.
    pub fn peers_string(&self, all_nodes: &[NodeConfig]) -> String {
        all_nodes
            .iter()
            .filter(|n| n.id != self.id)
            .map(|n| format!("{}={}:{}:{}", n.id, n.host, n.raft_port, n.grpc_port))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// PID 파일 경로
    pub fn pid_path(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(&self.home_dir).join("zeta4g.pid")
    }

    /// 로그 디렉토리 경로
    pub fn log_dir(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(&self.home_dir).join("logs")
    }

    /// 데이터 디렉토리 경로
    pub fn data_dir(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(&self.home_dir).join("databases")
    }
}

/// 시작 옵션
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupConfig {
    /// 시작 타임아웃 (초)
    #[serde(default = "default_startup_timeout")]
    pub timeout_secs: u64,
    /// 병렬 시작 여부
    #[serde(default = "default_true")]
    pub parallel: bool,
    /// 리더 선출 대기
    #[serde(default = "default_true")]
    pub wait_for_leader: bool,
    /// 노드 간 시작 간격 (밀리초, 순차 시작 시)
    #[serde(default = "default_start_delay")]
    pub start_delay_ms: u64,
}

fn default_startup_timeout() -> u64 {
    60
}

fn default_true() -> bool {
    true
}

fn default_start_delay() -> u64 {
    1000
}

impl Default for StartupConfig {
    fn default() -> Self {
        Self {
            timeout_secs: default_startup_timeout(),
            parallel: true,
            wait_for_leader: true,
            start_delay_ms: default_start_delay(),
        }
    }
}

/// 종료 옵션
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShutdownConfig {
    /// Graceful 종료 타임아웃 (초)
    #[serde(default = "default_shutdown_timeout")]
    pub graceful_timeout_secs: u64,
    /// 타임아웃 후 강제 종료
    #[serde(default = "default_true")]
    pub force_after_timeout: bool,
    /// 리더 마지막 종료 여부
    #[serde(default = "default_true")]
    pub leader_last: bool,
}

fn default_shutdown_timeout() -> u64 {
    30
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            graceful_timeout_secs: default_shutdown_timeout(),
            force_after_timeout: true,
            leader_last: true,
        }
    }
}

impl ClusterConfig {
    /// 파일에서 설정 로드
    pub fn load<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let content = fs::read_to_string(path.as_ref())?;
        toml::from_str(&content).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to parse cluster config: {}", e),
            )
        })
    }

    /// 파일에 설정 저장
    pub fn save<P: AsRef<Path>>(&self, path: P) -> io::Result<()> {
        let content = toml::to_string_pretty(self).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to serialize cluster config: {}", e),
            )
        })?;
        fs::write(path, content)
    }

    /// 설정 검증
    pub fn validate(&self) -> Result<(), String> {
        // 노드가 최소 1개 이상
        if self.nodes.is_empty() {
            return Err("At least one node is required".to_string());
        }

        // 노드 ID 중복 검사
        let mut ids = std::collections::HashSet::new();
        for node in &self.nodes {
            if !ids.insert(&node.id) {
                return Err(format!("Duplicate node ID: {}", node.id));
            }
        }

        // 포트 중복 검사
        let mut ports = std::collections::HashSet::new();
        for node in &self.nodes {
            let node_ports = [
                (node.http_port, "HTTP"),
                (node.bolt_port, "Bolt"),
                (node.grpc_port, "gRPC"),
                (node.raft_port, "Raft"),
            ];

            for (port, name) in node_ports {
                let key = format!("{}:{}", node.host, port);
                if !ports.insert(key.clone()) {
                    return Err(format!(
                        "Port conflict: {} port {} on {}",
                        name, port, node.host
                    ));
                }
            }
        }

        // 에디션 검사
        let valid_editions = ["ha", "gx"];
        if !valid_editions.contains(&self.cluster.edition.as_str()) {
            return Err(format!(
                "Invalid edition '{}'. Valid editions: {:?}",
                self.cluster.edition, valid_editions
            ));
        }

        Ok(())
    }

    /// 기본 클러스터 설정 생성
    pub fn default_cluster(name: &str, node_count: usize, base_dir: &Path) -> Self {
        let nodes = (0..node_count)
            .map(|i| {
                let node_num = i + 1;
                let port_offset = (i as u16) * 100;

                NodeConfig {
                    id: format!("node{}", node_num),
                    host: "127.0.0.1".to_string(),
                    home_dir: base_dir
                        .join(format!("node{}", node_num))
                        .to_string_lossy()
                        .to_string(),
                    http_port: 9044 + port_offset,
                    bolt_port: 9045 + port_offset,
                    grpc_port: 9046 + port_offset,
                    raft_port: 17000 + (i as u16),
                    env: HashMap::new(),
                }
            })
            .collect();

        Self {
            cluster: ClusterMeta {
                name: name.to_string(),
                edition: "ha".to_string(),
            },
            nodes,
            startup: StartupConfig::default(),
            shutdown: ShutdownConfig::default(),
        }
    }
}
