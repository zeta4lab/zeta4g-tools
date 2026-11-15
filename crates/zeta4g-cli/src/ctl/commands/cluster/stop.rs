//! cluster stop 명령 구현
//!
//! 클러스터 노드들을 종료합니다.

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use super::config::ClusterConfig;
use crate::ctl::utils::{is_process_running, kill_process, read_pid_file, remove_pid_file};

/// 노드 종료 결과
#[derive(Debug)]
struct NodeStopResult {
    node_id: String,
    success: bool,
    was_running: bool,
    error: Option<String>,
}

/// cluster stop 명령 실행
pub fn cmd_cluster_stop(config_path: PathBuf, force: bool, timeout: Option<u64>) -> ExitCode {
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

    let timeout_secs = timeout.unwrap_or(config.shutdown.graceful_timeout_secs);

    println!("Stopping cluster '{}'...", config.cluster.name);
    println!();

    // 노드 상태 확인 및 정렬
    let mut nodes_to_stop: Vec<_> = config
        .nodes
        .iter()
        .filter_map(|node| {
            let home = PathBuf::from(&node.home_dir);
            let pid = read_pid_file(&home)?;

            if is_process_running(pid) {
                Some((node.clone(), pid))
            } else {
                // Stale PID 파일 제거
                let _ = remove_pid_file(&home);
                None
            }
        })
        .collect();

    if nodes_to_stop.is_empty() {
        println!("No running nodes found");
        return ExitCode::SUCCESS;
    }

    if config.shutdown.leader_last {
        let leader = match super::runtime::current_leader(&config) {
            Ok(leader) => leader,
            Err(error) => {
                eprintln!(
                    "Warning: Cannot determine the Raft leader before shutdown; stopping in configuration order: {error}"
                );
                String::new()
            }
        };
        if !leader.is_empty() {
            nodes_to_stop.sort_by_key(|(node, _)| node.id == leader);
        }
    }

    let mut results = Vec::new();

    // 순차적으로 종료
    for (node, pid) in &nodes_to_stop {
        let result = stop_single_node(node, *pid, force, timeout_secs);
        results.push(result);
    }

    // 결과 출력
    println!();
    println!("Stop results:");
    println!("{:<8} {:<8} {:<10}", "Node", "PID", "Status");
    println!("{}", "-".repeat(30));

    let mut all_success = true;
    for result in &results {
        let status = if result.success {
            "\x1b[32mSTOPPED\x1b[0m"
        } else if !result.was_running {
            "\x1b[33mNOT RUNNING\x1b[0m"
        } else {
            all_success = false;
            "\x1b[31mFAILED\x1b[0m"
        };

        println!("{:<8} {:<8} {}", result.node_id, "-", status);

        if let Some(ref err) = result.error {
            eprintln!("  Error: {}", err);
        }
    }

    println!();
    if all_success {
        println!("Cluster '{}' stopped successfully", config.cluster.name);
        ExitCode::SUCCESS
    } else {
        eprintln!("Error: Some nodes failed to stop");
        ExitCode::FAILURE
    }
}

/// 단일 노드 종료
fn stop_single_node(
    node: &super::config::NodeConfig,
    pid: u32,
    force: bool,
    timeout_secs: u64,
) -> NodeStopResult {
    let home = PathBuf::from(&node.home_dir);

    println!("Stopping node '{}' (PID: {})...", node.id, pid);

    if force {
        // 강제 종료
        kill_process(pid, true);
        let _ = remove_pid_file(&home);

        return NodeStopResult {
            node_id: node.id.clone(),
            success: true,
            was_running: true,
            error: None,
        };
    }

    // Graceful 종료
    kill_process(pid, false);

    let start = Instant::now();
    let deadline = Duration::from_secs(timeout_secs);

    while start.elapsed() < deadline {
        if !is_process_running(pid) {
            let _ = remove_pid_file(&home);
            return NodeStopResult {
                node_id: node.id.clone(),
                success: true,
                was_running: true,
                error: None,
            };
        }
        thread::sleep(Duration::from_millis(500));
    }

    // 타임아웃 - 강제 종료 시도
    println!(
        "  Node '{}' graceful shutdown timed out, force killing...",
        node.id
    );
    kill_process(pid, true);
    thread::sleep(Duration::from_secs(1));

    if !is_process_running(pid) {
        let _ = remove_pid_file(&home);
        return NodeStopResult {
            node_id: node.id.clone(),
            success: true,
            was_running: true,
            error: None,
        };
    }

    NodeStopResult {
        node_id: node.id.clone(),
        success: false,
        was_running: true,
        error: Some("Failed to kill process".to_string()),
    }
}
