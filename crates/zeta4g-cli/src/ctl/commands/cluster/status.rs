//! cluster status 명령 구현
//!
//! 클러스터 상태를 확인합니다.

use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;

use super::config::ClusterConfig;
use super::runtime::{NodeRuntimeState, agreed_leader, inspect_cluster_nodes};

/// 노드 상태
#[derive(Debug, Clone, Serialize)]
struct NodeStatus {
    id: String,
    host: String,
    http_port: u16,
    bolt_port: u16,
    grpc_port: u16,
    raft_port: u16,
    pid: Option<u32>,
    lock_held: bool,
    running: bool,
    http_ready: bool,
    bolt_ready: bool,
    grpc_ready: bool,
    status: String,
    reason: String,
}

/// 클러스터 상태
#[derive(Debug, Clone, Serialize)]
struct ClusterStatus {
    name: String,
    edition: String,
    nodes: Vec<NodeStatus>,
    healthy_nodes: usize,
    total_nodes: usize,
    overall_status: String,
    leader: Option<String>,
}

/// cluster status 명령 실행
pub fn cmd_cluster_status(config_path: PathBuf, json: bool, verbose: bool) -> ExitCode {
    // 설정 파일 로드
    let config = match ClusterConfig::load(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "Error: Failed to load config '{}': {}",
                config_path.display(),
                e
            );
            return ExitCode::FAILURE;
        }
    };

    let inspections = match inspect_cluster_nodes(&config) {
        Ok(inspections) => inspections,
        Err(error) => {
            eprintln!("Error: Cluster status inspection failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let raft_observations: Vec<_> = inspections
        .iter()
        .filter_map(|inspection| inspection.raft.clone())
        .collect();
    let leader = agreed_leader(config.nodes.len(), &raft_observations).map(|leader| leader.node_id);
    let consensus_ready = leader.is_some();
    if inspections.len() != config.nodes.len()
        || config
            .nodes
            .iter()
            .zip(&inspections)
            .any(|(node, inspection)| node.id != inspection.id)
    {
        eprintln!("Error: Cluster status inspection did not cover the configured nodes");
        return ExitCode::FAILURE;
    }

    // 각 노드 상태 확인
    let node_statuses: Vec<NodeStatus> = config
        .nodes
        .iter()
        .zip(&inspections)
        .map(|(node, inspection)| NodeStatus {
            id: node.id.clone(),
            host: node.host.clone(),
            http_port: node.http_port,
            bolt_port: node.bolt_port,
            grpc_port: node.grpc_port,
            raft_port: node.raft_port,
            pid: inspection.pid,
            lock_held: inspection.lock_held,
            running: inspection.process_running,
            http_ready: inspection.readiness.http,
            bolt_ready: inspection.readiness.bolt,
            grpc_ready: inspection.readiness.grpc,
            status: inspection.state.as_str().to_string(),
            reason: inspection.reason.clone(),
        })
        .collect();

    let healthy_nodes = node_statuses
        .iter()
        .filter(|n| n.status == NodeRuntimeState::Running.as_str())
        .count();

    let running_nodes = node_statuses.iter().filter(|n| n.running).count();

    let overall_status = if healthy_nodes == node_statuses.len() && consensus_ready {
        "HEALTHY".to_string()
    } else if healthy_nodes > node_statuses.len() / 2 && consensus_ready {
        "DEGRADED".to_string()
    } else if running_nodes > 0 {
        "CRITICAL".to_string()
    } else {
        "DOWN".to_string()
    };

    let cluster_status = ClusterStatus {
        name: config.cluster.name.clone(),
        edition: config.cluster.edition.clone(),
        nodes: node_statuses.clone(),
        healthy_nodes,
        total_nodes: node_statuses.len(),
        overall_status: overall_status.clone(),
        leader,
    };

    // 출력
    if json {
        match serde_json::to_string_pretty(&cluster_status) {
            Ok(s) => println!("{}", s),
            Err(e) => {
                eprintln!("Error: Failed to serialize status: {}", e);
                return ExitCode::FAILURE;
            }
        }
    } else {
        print_status_table(&cluster_status, verbose);
    }

    // 상태에 따른 종료 코드
    match overall_status.as_str() {
        "HEALTHY" => ExitCode::SUCCESS,
        "DEGRADED" => ExitCode::from(1),
        "CRITICAL" => ExitCode::from(2),
        "DOWN" => ExitCode::from(3),
        _ => ExitCode::FAILURE,
    }
}

/// 상태 테이블 출력
fn print_status_table(status: &ClusterStatus, verbose: bool) {
    // 헤더
    let overall_colored = match status.overall_status.as_str() {
        "HEALTHY" => "\x1b[32mHEALTHY\x1b[0m",
        "DEGRADED" => "\x1b[33mDEGRADED\x1b[0m",
        "CRITICAL" => "\x1b[31mCRITICAL\x1b[0m",
        "DOWN" => "\x1b[31mDOWN\x1b[0m",
        s => s,
    };

    println!("Cluster: {}", status.name);
    println!("Edition: {}", status.edition);
    println!(
        "Status:  {} ({}/{} nodes healthy)",
        overall_colored, status.healthy_nodes, status.total_nodes
    );
    println!(
        "Leader:  {}",
        status.leader.as_deref().unwrap_or("not elected")
    );
    println!();

    // 노드 테이블
    if verbose {
        println!(
            "{:<8} {:<8} {:<15} {:<6} {:<6} {:<6} {:<6} {:<5} {:<5} {:<5} {:<10}",
            "ID", "PID", "Host", "HTTP", "Bolt", "gRPC", "Raft", "HTTP", "Bolt", "gRPC", "Status"
        );
        println!("{}", "-".repeat(100));
    } else {
        println!(
            "{:<8} {:<8} {:<20} {:<10}",
            "ID", "PID", "Endpoint", "Status"
        );
        println!("{}", "-".repeat(50));
    }

    for node in &status.nodes {
        let status_colored = match node.status.as_str() {
            "RUNNING" => "\x1b[32mRUNNING\x1b[0m",
            "STALE_PID" => "\x1b[33mSTALE_PID\x1b[0m",
            "UNRESPONSIVE" => "\x1b[31mUNRESPONSIVE\x1b[0m",
            "CONFLICT" => "\x1b[31mCONFLICT\x1b[0m",
            "STOPPED" => "\x1b[31mSTOPPED\x1b[0m",
            s => s,
        };

        let pid_str = node
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());

        if verbose {
            let http_ok = if node.http_ready {
                "\x1b[32m✓\x1b[0m"
            } else {
                "\x1b[31m✗\x1b[0m"
            };
            let bolt_ok = if node.bolt_ready {
                "\x1b[32m✓\x1b[0m"
            } else {
                "\x1b[31m✗\x1b[0m"
            };
            let grpc_ok = if node.grpc_ready {
                "\x1b[32m✓\x1b[0m"
            } else {
                "\x1b[31m✗\x1b[0m"
            };

            println!(
                "{:<8} {:<8} {:<15} {:<6} {:<6} {:<6} {:<6} {:<5} {:<5} {:<5} {}",
                node.id,
                pid_str,
                node.host,
                node.http_port,
                node.bolt_port,
                node.grpc_port,
                node.raft_port,
                http_ok,
                bolt_ok,
                grpc_ok,
                status_colored
            );
            println!("  {}", node.reason);
        } else {
            let endpoint = format!("{}:{}", node.host, node.bolt_port);
            println!(
                "{:<8} {:<8} {:<20} {}",
                node.id, pid_str, endpoint, status_colored
            );
        }
    }
}
