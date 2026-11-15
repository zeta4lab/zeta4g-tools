//! Read-only server-process and Raft runtime inspection for cluster lifecycle commands.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::runtime::Runtime;
use zeta4g_cli_grpc::{ClusterClient, GrpcClientConfig};
use zeta4g_server_lifecycle::{
    PidLockState, check_health, check_health_detailed, inspect_pid_lock, is_process_running,
};

use super::config::{ClusterConfig, NodeConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodeRuntimeState {
    Running,
    Stopped,
    StalePid,
    Unresponsive,
    Conflict,
}

impl NodeRuntimeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "RUNNING",
            Self::Stopped => "STOPPED",
            Self::StalePid => "STALE_PID",
            Self::Unresponsive => "UNRESPONSIVE",
            Self::Conflict => "CONFLICT",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolReadiness {
    pub http: bool,
    pub bolt: bool,
    pub grpc: bool,
}

impl ProtocolReadiness {
    fn any(&self) -> bool {
        self.http || self.bolt || self.grpc
    }

    pub(super) fn all(&self) -> bool {
        self.http && self.bolt && self.grpc
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RaftObservation {
    pub node_id: String,
    pub state: String,
    pub current_term: u64,
    pub leader_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderObservation {
    pub node_id: String,
    pub current_term: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeInspection {
    pub id: String,
    pub pid: Option<u32>,
    pub process_running: bool,
    pub lock_held: bool,
    pub readiness: ProtocolReadiness,
    pub raft: Option<RaftObservation>,
    pub state: NodeRuntimeState,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidFileValue {
    Missing,
    Valid(u32),
    Malformed,
}

pub fn inspect_cluster_nodes(config: &ClusterConfig) -> Result<Vec<NodeInspection>, String> {
    let runtime = Runtime::new().map_err(|error| format!("Failed to create runtime: {error}"))?;
    config
        .nodes
        .iter()
        .map(|node| inspect_node(&runtime, node))
        .collect()
}

pub fn inspect_cluster_node(node: &NodeConfig) -> Result<NodeInspection, String> {
    let runtime = Runtime::new().map_err(|error| format!("Failed to create runtime: {error}"))?;
    inspect_node(&runtime, node)
}

fn inspect_node(runtime: &Runtime, node: &NodeConfig) -> Result<NodeInspection, String> {
    let home = PathBuf::from(&node.home_dir);
    let pid_path = node.pid_path();
    let pid_value = match fs::read_to_string(&pid_path) {
        Ok(value) => match value.trim().parse::<u32>() {
            Ok(pid) => PidFileValue::Valid(pid),
            Err(_) => PidFileValue::Malformed,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => PidFileValue::Missing,
        Err(error) => {
            return Err(format!(
                "Failed to read node '{}' PID file '{}': {error}",
                node.id,
                pid_path.display()
            ));
        }
    };
    let lock_state = inspect_pid_lock(&home).map_err(|error| {
        format!(
            "Failed to inspect node '{}' PID lock '{}': {error}",
            node.id,
            pid_path.display()
        )
    })?;
    let pid = match pid_value {
        PidFileValue::Valid(pid) => Some(pid),
        PidFileValue::Missing | PidFileValue::Malformed => None,
    };
    let process_running = pid.is_some_and(is_process_running);
    let health = check_health_detailed(&node.host, node.http_port, node.bolt_port);
    let readiness = ProtocolReadiness {
        http: health.http_ready,
        bolt: health.bolt_handshake,
        grpc: check_health(&node.host, node.grpc_port),
    };
    let raft = if readiness.grpc {
        runtime.block_on(fetch_raft_observation(node))
    } else {
        None
    };
    let (state, reason) = classify_node(
        &node.id,
        pid_value,
        lock_state,
        process_running,
        &readiness,
        raft.as_ref(),
    );

    Ok(NodeInspection {
        id: node.id.clone(),
        pid,
        process_running,
        lock_held: lock_state == PidLockState::Locked,
        readiness,
        raft,
        state,
        reason,
    })
}

fn classify_node(
    expected_node_id: &str,
    pid_value: PidFileValue,
    lock_state: PidLockState,
    process_running: bool,
    readiness: &ProtocolReadiness,
    raft: Option<&RaftObservation>,
) -> (NodeRuntimeState, String) {
    let endpoint_responding = readiness.any() || raft.is_some();
    if lock_state == PidLockState::Locked {
        let PidFileValue::Valid(pid) = pid_value else {
            return (
                NodeRuntimeState::Conflict,
                "PID lock is held but the PID file is missing or malformed".to_string(),
            );
        };
        if !process_running {
            return (
                NodeRuntimeState::Conflict,
                format!("PID lock is held but PID {pid} is not running"),
            );
        }
        if let Some(observation) = raft
            && observation.node_id != expected_node_id
        {
            return (
                NodeRuntimeState::Conflict,
                format!(
                    "configured node '{expected_node_id}' reached Raft node '{}'",
                    observation.node_id
                ),
            );
        }
        if readiness.all() && raft.is_some() {
            return (
                NodeRuntimeState::Running,
                "managed daemon and all required protocols are ready".to_string(),
            );
        }
        return (
            NodeRuntimeState::Unresponsive,
            "managed daemon is running but one or more required protocols are unavailable"
                .to_string(),
        );
    }

    if endpoint_responding {
        return (
            NodeRuntimeState::Conflict,
            "configured endpoint responds without the expected managed PID lock".to_string(),
        );
    }

    match pid_value {
        PidFileValue::Missing => (
            NodeRuntimeState::Stopped,
            "no PID file, lock, or responding endpoint".to_string(),
        ),
        PidFileValue::Malformed => (
            NodeRuntimeState::StalePid,
            "PID file is malformed and no managed daemon is present".to_string(),
        ),
        PidFileValue::Valid(pid) if process_running => (
            NodeRuntimeState::StalePid,
            format!("PID {pid} is alive but does not own the daemon PID lock"),
        ),
        PidFileValue::Valid(pid) => (
            NodeRuntimeState::StalePid,
            format!("PID {pid} is no longer running"),
        ),
    }
}

async fn fetch_raft_observation(node: &NodeConfig) -> Option<RaftObservation> {
    let address = format!("{}:{}", node.host, node.grpc_port);
    let client_config = GrpcClientConfig::new(&address)
        .with_connect_timeout(500)
        .with_request_timeout(1000);
    for attempt in 0..3 {
        if let Ok(mut client) = ClusterClient::connect(&client_config).await
            && let Ok(status) = client.get_raft_status().await
        {
            return Some(RaftObservation {
                node_id: status.node_id,
                state: status.state,
                current_term: status.current_term,
                leader_id: status.leader_id,
            });
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    None
}

pub fn observe_raft(config: &ClusterConfig) -> Result<Vec<RaftObservation>, String> {
    let runtime = Runtime::new().map_err(|error| format!("Failed to create runtime: {error}"))?;
    Ok(runtime.block_on(async {
        let mut observations = Vec::new();
        for node in &config.nodes {
            if let Some(observation) = fetch_raft_observation(node).await
                && observation.node_id == node.id
            {
                observations.push(observation);
            }
        }
        observations
    }))
}

pub fn agreed_leader(
    node_count: usize,
    observations: &[RaftObservation],
) -> Option<LeaderObservation> {
    let quorum = (node_count / 2) + 1;
    let mut reports: HashMap<(String, u64), usize> = HashMap::new();
    for observation in observations {
        if !observation.leader_id.is_empty() {
            *reports
                .entry((observation.leader_id.clone(), observation.current_term))
                .or_default() += 1;
        }
    }

    let mut candidates = reports
        .into_iter()
        .filter(|((leader_id, term), count)| {
            *count >= quorum
                && observations.iter().any(|observation| {
                    observation.node_id == *leader_id
                        && observation.state == "leader"
                        && observation.current_term == *term
                })
        })
        .map(|((node_id, current_term), _)| LeaderObservation {
            node_id,
            current_term,
        });
    let leader = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    Some(leader)
}

pub fn current_leader(config: &ClusterConfig) -> Result<String, String> {
    let observations = observe_raft(config)?;
    agreed_leader(config.nodes.len(), &observations)
        .map(|leader| leader.node_id)
        .ok_or_else(|| {
            format!(
                "No quorum-agreed Raft leader among {}/{} responding nodes",
                observations.len(),
                config.nodes.len()
            )
        })
}

pub fn wait_for_leader_election(
    config: &ClusterConfig,
    timeout: Duration,
    expected: Option<&LeaderObservation>,
) -> Result<String, String> {
    let started = Instant::now();
    while started.elapsed() < timeout {
        let observations = observe_raft(config)?;
        if observations.len() == config.nodes.len()
            && let Some(leader) = agreed_leader(config.nodes.len(), &observations)
        {
            let all_agree = observations.iter().all(|observation| {
                observation.leader_id == leader.node_id
                    && observation.current_term == leader.current_term
            });
            let expected_matches =
                expected.is_none_or(|expected| leader_matches_expected(&leader, expected));
            if all_agree && expected_matches {
                return Ok(leader.node_id);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    let expectation = expected.map_or_else(
        || "one leader".to_string(),
        |leader| {
            format!(
                "leader '{}' in term {} or later",
                leader.node_id, leader.current_term
            )
        },
    );
    Err(format!(
        "Cluster did not converge on {expectation} across all {} nodes within {} seconds",
        config.nodes.len(),
        timeout.as_secs()
    ))
}

fn leader_matches_expected(observed: &LeaderObservation, expected: &LeaderObservation) -> bool {
    observed.node_id == expected.node_id && observed.current_term >= expected.current_term
}

#[cfg(test)]
mod tests {
    use super::{
        LeaderObservation, NodeRuntimeState, PidFileValue, ProtocolReadiness, RaftObservation,
        agreed_leader, classify_node, leader_matches_expected,
    };
    use zeta4g_server_lifecycle::PidLockState;

    fn readiness(all: bool) -> ProtocolReadiness {
        ProtocolReadiness {
            http: all,
            bolt: all,
            grpc: all,
        }
    }

    fn raft(node_id: &str, state: &str, term: u64, leader_id: &str) -> RaftObservation {
        RaftObservation {
            node_id: node_id.to_string(),
            state: state.to_string(),
            current_term: term,
            leader_id: leader_id.to_string(),
        }
    }

    #[test]
    fn classifies_runtime_states_without_mutation() {
        let running_raft = raft("node1", "leader", 3, "node1");
        let mismatched_raft = raft("node2", "leader", 3, "node2");
        let cases = [
            (
                PidFileValue::Missing,
                PidLockState::Missing,
                false,
                readiness(false),
                None,
                NodeRuntimeState::Stopped,
            ),
            (
                PidFileValue::Malformed,
                PidLockState::Unlocked,
                false,
                readiness(false),
                None,
                NodeRuntimeState::StalePid,
            ),
            (
                PidFileValue::Valid(999_999),
                PidLockState::Unlocked,
                false,
                readiness(false),
                None,
                NodeRuntimeState::StalePid,
            ),
            (
                PidFileValue::Valid(std::process::id()),
                PidLockState::Unlocked,
                true,
                readiness(false),
                None,
                NodeRuntimeState::StalePid,
            ),
            (
                PidFileValue::Valid(std::process::id()),
                PidLockState::Locked,
                true,
                readiness(true),
                Some(&running_raft),
                NodeRuntimeState::Running,
            ),
            (
                PidFileValue::Valid(std::process::id()),
                PidLockState::Locked,
                true,
                readiness(false),
                None,
                NodeRuntimeState::Unresponsive,
            ),
            (
                PidFileValue::Malformed,
                PidLockState::Locked,
                true,
                readiness(false),
                None,
                NodeRuntimeState::Conflict,
            ),
            (
                PidFileValue::Valid(std::process::id()),
                PidLockState::Locked,
                true,
                readiness(true),
                Some(&mismatched_raft),
                NodeRuntimeState::Conflict,
            ),
            (
                PidFileValue::Missing,
                PidLockState::Missing,
                false,
                readiness(true),
                None,
                NodeRuntimeState::Conflict,
            ),
        ];

        for (pid, lock, alive, protocols, observation, expected) in cases {
            let (actual, _) = classify_node("node1", pid, lock, alive, &protocols, observation);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn requires_quorum_reports_and_the_reported_leader() {
        let observations = vec![
            raft("node1", "leader", 4, "node1"),
            raft("node2", "follower", 4, "node1"),
        ];
        assert_eq!(
            agreed_leader(3, &observations),
            Some(LeaderObservation {
                node_id: "node1".to_string(),
                current_term: 4,
            })
        );

        let lone_report = vec![raft("node1", "leader", 4, "node1")];
        assert_eq!(agreed_leader(3, &lone_report), None);
    }

    #[test]
    fn preserves_the_existing_leader_across_non_decreasing_terms() {
        let expected = LeaderObservation {
            node_id: "node1".to_string(),
            current_term: 4,
        };
        assert!(leader_matches_expected(
            &LeaderObservation {
                node_id: "node1".to_string(),
                current_term: 5,
            },
            &expected,
        ));
        assert!(!leader_matches_expected(
            &LeaderObservation {
                node_id: "node2".to_string(),
                current_term: 5,
            },
            &expected,
        ));
        assert!(!leader_matches_expected(
            &LeaderObservation {
                node_id: "node1".to_string(),
                current_term: 3,
            },
            &expected,
        ));
    }
}
