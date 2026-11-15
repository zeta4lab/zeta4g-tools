//! cluster start 명령 구현
//!
//! 클러스터 노드들을 시작합니다.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use zeta4g_common::RuntimeProfile;
use zeta4g_data_protection::ensure_owner_only_directory;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use super::config::{ClusterConfig, NodeConfig};
use super::runtime::{
    NodeRuntimeState, agreed_leader, inspect_cluster_node, inspect_cluster_nodes,
};
use crate::ctl::commands::start::{create_owner_only_log, find_server_binary};
use crate::ctl::utils::{
    PidLockState, inspect_pid_lock, is_process_running, kill_process, read_pid_file,
    remove_pid_file, remove_pid_file_if_unlocked,
};

/// 노드 시작 결과
#[derive(Debug)]
struct NodeStartResult {
    node_id: String,
    home_dir: String,
    success: bool,
    pid: Option<u32>,
    error: Option<String>,
}

fn node_command(
    config: &ClusterConfig,
    node: &NodeConfig,
    server_bin: &Path,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
) -> Command {
    let mut command = Command::new(server_bin);
    command
        .args(["--host", &node.host])
        .args(["--http-port", &node.http_port.to_string()])
        .args(["--bolt-port", &node.bolt_port.to_string()])
        .args(["--grpc-port", &node.grpc_port.to_string()])
        .args(["--node-id", &node.id])
        .args(["--raft-port", &node.raft_port.to_string()])
        .args(["--data-dir", &node.data_dir().to_string_lossy()])
        .args(["--log-dir", &node.log_dir().to_string_lossy()])
        .env("ZETA4G_HOME", &node.home_dir)
        .env("ZETA4G_EDITION", &config.cluster.edition);

    let peers = node.peers_string(&config.nodes);
    if !peers.is_empty() {
        command.args(["--peers", &peers]);
    }
    if no_auth {
        command.arg("--no-auth");
    }
    if let Some(profile) = profile {
        command.args(["--profile", profile.as_str()]);
    }
    for (key, value) in &node.env {
        command.env(key, value);
    }
    command
}

/// Validate every candidate with the exact daemon arguments before creating
/// controller logs/directories or stopping a running process.
pub(super) fn preflight_cluster_nodes(
    config: &ClusterConfig,
    nodes: &[NodeConfig],
    server_bin: &Path,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
) -> Result<(), String> {
    for node in nodes {
        let output = node_command(config, node, server_bin, no_auth, profile)
            .arg("--effective-config-json")
            .output()
            .map_err(|error| {
                format!(
                    "cannot inspect node '{}' with {}: {error}",
                    node.id,
                    server_bin.display()
                )
            })?;
        if !output.status.success() {
            return Err(format!(
                "node '{}' security preflight failed: {}",
                node.id,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        serde_json::from_slice::<serde_json::Value>(&output.stdout).map_err(|error| {
            format!(
                "node '{}' returned invalid effective configuration: {error}",
                node.id
            )
        })?;
    }
    Ok(())
}

fn prepare_node_directories(node: &NodeConfig) -> Result<(), String> {
    for (kind, directory) in [
        ("home", PathBuf::from(&node.home_dir)),
        ("log", node.log_dir()),
        ("data", node.data_dir()),
    ] {
        ensure_owner_only_directory(&directory).map_err(|error| {
            format!(
                "failed to prepare {kind} directory '{}': {error}",
                directory.display()
            )
        })?;
    }
    Ok(())
}

/// cluster start 명령 실행
pub fn cmd_cluster_start(
    config_path: PathBuf,
    server_path: Option<PathBuf>,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    timeout: Option<u64>,
    sequential: bool,
    no_wait_leader: bool,
) -> ExitCode {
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

    // 설정 검증
    if let Err(e) = config.validate() {
        eprintln!("Error: Invalid configuration: {}", e);
        return ExitCode::FAILURE;
    }

    let timeout_secs = timeout.unwrap_or(config.startup.timeout_secs);
    let wait_for_authenticated_leader = profile != Some(RuntimeProfile::LocalTest)
        && !no_wait_leader
        && config.startup.wait_for_leader;

    println!("Starting cluster '{}'...", config.cluster.name);
    println!("  Edition: {}", config.cluster.edition);
    println!("  Nodes:   {}", config.nodes.len());
    println!();

    let inspections = match inspect_cluster_nodes(&config) {
        Ok(inspections) => inspections,
        Err(error) => {
            eprintln!("Error: Cluster preflight inspection failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let blocked: Vec<_> = inspections
        .iter()
        .filter(|inspection| {
            matches!(
                inspection.state,
                NodeRuntimeState::Unresponsive | NodeRuntimeState::Conflict
            )
        })
        .collect();
    if !blocked.is_empty() {
        eprintln!("Error: Cluster start blocked by unsafe node state:");
        for inspection in blocked {
            eprintln!(
                "  {}: {} ({})",
                inspection.id,
                inspection.state.as_str(),
                inspection.reason
            );
        }
        eprintln!("No node was started or stopped.");
        return ExitCode::FAILURE;
    }

    let preserved: Vec<_> = inspections
        .iter()
        .filter(|inspection| inspection.state == NodeRuntimeState::Running)
        .collect();
    let candidates: Vec<NodeConfig> = config
        .nodes
        .iter()
        .filter(|node| {
            inspections.iter().any(|inspection| {
                inspection.id == node.id
                    && matches!(
                        inspection.state,
                        NodeRuntimeState::Stopped | NodeRuntimeState::StalePid
                    )
            })
        })
        .cloned()
        .collect();
    let raft_observations: Vec<_> = inspections
        .iter()
        .filter_map(|inspection| inspection.raft.clone())
        .collect();
    let existing_leader = agreed_leader(config.nodes.len(), &raft_observations);

    if candidates.is_empty() {
        println!("All configured nodes are already running; nothing to start.");
        if wait_for_authenticated_leader {
            print!("Verifying Raft convergence");
            std::io::stdout().flush().ok();
            match super::runtime::wait_for_leader_election(
                &config,
                Duration::from_secs(timeout_secs),
                existing_leader.as_ref(),
            ) {
                Ok(leader_id) => println!(" \x1b[32mOK\x1b[0m ({leader_id})"),
                Err(error) => {
                    println!(" \x1b[31mFAILED\x1b[0m");
                    eprintln!("Error: {error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let server_bin = match find_server_binary(&config.cluster.edition, server_path.as_deref()) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = preflight_cluster_nodes(&config, &candidates, &server_bin, no_auth, profile)
    {
        eprintln!("Error: Cluster security preflight failed: {error}");
        eprintln!("No node was started or stopped.");
        return ExitCode::FAILURE;
    }

    for inspection in &inspections {
        if inspection.state == NodeRuntimeState::StalePid {
            let Some(node) = config.nodes.iter().find(|node| node.id == inspection.id) else {
                eprintln!(
                    "Error: Node '{}' disappeared from configuration",
                    inspection.id
                );
                return ExitCode::FAILURE;
            };
            let current = match inspect_cluster_node(node) {
                Ok(current) => current,
                Err(error) => {
                    eprintln!(
                        "Error: Failed to revalidate stale PID for node '{}': {error}",
                        node.id
                    );
                    return ExitCode::FAILURE;
                }
            };
            if current.state != NodeRuntimeState::StalePid {
                eprintln!(
                    "Error: Node '{}' changed from STALE_PID to {} during preflight; no node was started",
                    node.id,
                    current.state.as_str()
                );
                return ExitCode::FAILURE;
            }
            match remove_pid_file_if_unlocked(Path::new(&node.home_dir)) {
                Ok(true) => {}
                Ok(false) => {
                    eprintln!(
                        "Error: Node '{}' PID lock changed during preflight; no node was started",
                        node.id
                    );
                    return ExitCode::FAILURE;
                }
                Err(error) => {
                    eprintln!(
                        "Error: Failed to remove stale PID file for node '{}': {error}",
                        node.id
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    // 서버의 protected-path preflight보다 먼저 owner-only runtime 경계를 준비한다.
    for node in &candidates {
        if let Err(error) = prepare_node_directories(node) {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    }

    // 노드 시작
    let results = if sequential || !config.startup.parallel {
        start_nodes_sequential(
            &config,
            &candidates,
            &server_bin,
            no_auth,
            profile,
            timeout_secs,
        )
    } else {
        start_nodes_parallel(
            &config,
            &candidates,
            &server_bin,
            no_auth,
            profile,
            timeout_secs,
        )
    };

    // 결과 확인
    let mut all_success = true;
    println!();
    println!("Start results:");
    println!("{:<8} {:<8} {:<10}", "Node", "PID", "Status");
    println!("{}", "-".repeat(30));

    for inspection in &preserved {
        let pid = inspection
            .pid
            .map_or_else(|| "-".to_string(), |pid| pid.to_string());
        println!("{:<8} {:<8} \x1b[32mPRESERVED\x1b[0m", inspection.id, pid);
    }

    for result in &results {
        let status = if result.success {
            "\x1b[32mOK\x1b[0m"
        } else {
            all_success = false;
            "\x1b[31mFAILED\x1b[0m"
        };

        let pid_str = result
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());

        println!("{:<8} {:<8} {}", result.node_id, pid_str, status);

        if let Some(ref err) = result.error {
            eprintln!("  Error: {}", err);
        }
    }

    if !all_success {
        eprintln!();
        eprintln!("Error: Some nodes failed to start");
        eprintln!("Cleaning up nodes started by this command...");
        for error in cleanup_started_nodes(&results, 5) {
            eprintln!("Error: {error}");
        }
        return ExitCode::FAILURE;
    }

    // 리더 선출 대기
    if wait_for_authenticated_leader {
        println!();
        print!("Waiting for leader election");
        std::io::stdout().flush().ok();

        match super::runtime::wait_for_leader_election(
            &config,
            Duration::from_secs(timeout_secs),
            existing_leader.as_ref(),
        ) {
            Ok(leader_id) => println!(" \x1b[32mOK\x1b[0m ({leader_id})"),
            Err(error) => {
                println!(" \x1b[31mFAILED\x1b[0m");
                eprintln!("Error: {error}");
                eprintln!("Cleaning up nodes started by this command...");
                for cleanup_error in cleanup_started_nodes(&results, 5) {
                    eprintln!("Error: {cleanup_error}");
                }
                return ExitCode::FAILURE;
            }
        }
    }

    println!();
    println!("Cluster '{}' started successfully", config.cluster.name);
    println!();
    println!("Connect with:");
    for node in &config.nodes {
        println!("  z4g shell --address {}:{}", node.host, node.bolt_port);
    }

    ExitCode::SUCCESS
}

/// 순차적으로 노드 시작
fn start_nodes_sequential(
    config: &ClusterConfig,
    nodes: &[NodeConfig],
    server_bin: &Path,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    timeout_secs: u64,
) -> Vec<NodeStartResult> {
    let mut results = Vec::new();

    for node in nodes {
        println!("Starting node '{}'...", node.id);

        let result = start_single_node(config, node, server_bin, no_auth, profile, timeout_secs);
        let success = result.success;
        results.push(result);

        if !success {
            eprintln!("Error: Node '{}' failed to start, aborting", node.id);
            break;
        }

        // 순차 시작 시 딜레이
        if config.startup.start_delay_ms > 0 {
            thread::sleep(Duration::from_millis(config.startup.start_delay_ms));
        }
    }

    results
}

/// 병렬로 노드 시작
fn start_nodes_parallel(
    config: &ClusterConfig,
    nodes: &[NodeConfig],
    server_bin: &Path,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    timeout_secs: u64,
) -> Vec<NodeStartResult> {
    let results = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();

    for node in nodes {
        let node = node.clone();
        let config = config.clone();
        let server_bin = server_bin.to_path_buf();
        let results = Arc::clone(&results);

        let handle = thread::spawn(move || {
            let result =
                start_single_node(&config, &node, &server_bin, no_auth, profile, timeout_secs);
            match results.lock() {
                Ok(mut results) => results.push(result),
                Err(poisoned) => poisoned.into_inner().push(result),
            }
        });

        handles.push(handle);
    }

    // 모든 스레드 완료 대기
    for handle in handles {
        let _ = handle.join();
    }

    let mut results = match results.lock() {
        Ok(results) => results,
        Err(poisoned) => poisoned.into_inner(),
    };
    // 노드 ID 순으로 정렬
    results.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    std::mem::take(&mut *results)
}

/// 단일 노드 시작
fn start_single_node(
    config: &ClusterConfig,
    node: &NodeConfig,
    server_bin: &Path,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    timeout_secs: u64,
) -> NodeStartResult {
    let home = PathBuf::from(&node.home_dir);

    // 로그 파일 생성
    let log_path = node.log_dir().join(format!("{}.log", node.id));
    let log_file = match create_owner_only_log(&log_path) {
        Ok(f) => f,
        Err(e) => {
            return NodeStartResult {
                node_id: node.id.clone(),
                home_dir: node.home_dir.clone(),
                success: false,
                pid: None,
                error: Some(format!("Failed to create log file: {}", e)),
            };
        }
    };

    let log_file_err = match log_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            return NodeStartResult {
                node_id: node.id.clone(),
                home_dir: node.home_dir.clone(),
                success: false,
                pid: None,
                error: Some(format!("Failed to clone log file: {}", e)),
            };
        }
    };

    let mut cmd = node_command(config, node, server_bin, no_auth, profile);

    #[cfg(unix)]
    cmd.process_group(0);

    // 표준 출력/에러를 로그 파일로
    cmd.stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file_err));

    // 프로세스 시작
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return NodeStartResult {
                node_id: node.id.clone(),
                home_dir: node.home_dir.clone(),
                success: false,
                pid: None,
                error: Some(format!("Failed to spawn process: {}", e)),
            };
        }
    };

    let pid = child.id();

    // 준비 대기
    let start = Instant::now();
    let deadline = Duration::from_secs(timeout_secs);

    loop {
        if start.elapsed() > deadline {
            return NodeStartResult {
                node_id: node.id.clone(),
                home_dir: node.home_dir.clone(),
                success: false,
                pid: Some(pid),
                error: Some("Startup timeout".to_string()),
            };
        }

        if let Ok(inspection) = inspect_cluster_node(node) {
            if inspection.process_running && inspection.lock_held && inspection.readiness.all() {
                return NodeStartResult {
                    node_id: node.id.clone(),
                    home_dir: node.home_dir.clone(),
                    success: true,
                    pid: Some(pid),
                    error: None,
                };
            }
            match inspection.state {
                NodeRuntimeState::Running => {
                    return NodeStartResult {
                        node_id: node.id.clone(),
                        home_dir: node.home_dir.clone(),
                        success: true,
                        pid: Some(pid),
                        error: None,
                    };
                }
                NodeRuntimeState::Conflict => {
                    return NodeStartResult {
                        node_id: node.id.clone(),
                        home_dir: node.home_dir.clone(),
                        success: false,
                        pid: Some(pid),
                        error: Some(inspection.reason),
                    };
                }
                NodeRuntimeState::Stopped
                | NodeRuntimeState::StalePid
                | NodeRuntimeState::Unresponsive => {}
            }
        }

        // 프로세스 종료 확인
        if !is_process_running(pid) {
            let _ = remove_pid_file(&home);
            return NodeStartResult {
                node_id: node.id.clone(),
                home_dir: node.home_dir.clone(),
                success: false,
                pid: Some(pid),
                error: Some("Process terminated unexpectedly".to_string()),
            };
        }

        thread::sleep(Duration::from_millis(500));
    }
}

/// Clean up only processes spawned by this invocation.
fn cleanup_started_nodes(results: &[NodeStartResult], timeout_secs: u64) -> Vec<String> {
    let mut errors = Vec::new();
    for result in results.iter().rev() {
        let Some(pid) = result.pid else {
            continue;
        };
        let home = Path::new(&result.home_dir);
        let current_pid = read_pid_file(home);
        if current_pid != Some(pid) {
            if !is_process_running(pid) {
                continue;
            }
            errors.push(format!(
                "Refusing to clean node '{}': recorded PID {pid} no longer owns its PID file",
                result.node_id
            ));
            continue;
        }
        match inspect_pid_lock(home) {
            Ok(PidLockState::Locked) => {}
            Ok(_) => {
                if !is_process_running(pid) {
                    if let Err(error) = remove_pid_file(home) {
                        errors.push(format!(
                            "Failed to remove stopped node '{}' PID file: {error}",
                            result.node_id
                        ));
                    }
                    continue;
                }
                errors.push(format!(
                    "Refusing to clean node '{}': PID {pid} does not hold the daemon lock",
                    result.node_id
                ));
                continue;
            }
            Err(error) => {
                errors.push(format!(
                    "Failed to inspect node '{}' during cleanup: {error}",
                    result.node_id
                ));
                continue;
            }
        }

        let _ = kill_process(pid, false);
        let started = Instant::now();
        while is_process_running(pid) && started.elapsed() < Duration::from_secs(timeout_secs) {
            thread::sleep(Duration::from_millis(100));
        }
        if is_process_running(pid) {
            let _ = kill_process(pid, true);
            thread::sleep(Duration::from_millis(500));
        }
        if is_process_running(pid) {
            errors.push(format!(
                "Failed to stop node '{}' PID {pid} during startup rollback",
                result.node_id
            ));
        } else if read_pid_file(home) == Some(pid)
            && let Err(error) = remove_pid_file(home)
        {
            errors.push(format!(
                "Failed to remove node '{}' PID file after rollback: {error}",
                result.node_id
            ));
        }
    }
    errors
}

/// 롤링 재시작용 단일 노드 시작 (restart.rs에서 사용)
pub fn start_single_node_rolling(
    config: &ClusterConfig,
    node: &NodeConfig,
    server_bin: &Path,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    timeout_secs: u64,
) -> bool {
    let result = start_single_node(config, node, server_bin, no_auth, profile, timeout_secs);
    result.success
}

#[cfg(test)]
mod tests {
    use super::{NodeStartResult, cleanup_started_nodes, prepare_node_directories};
    use crate::ctl::commands::cluster::config::NodeConfig;
    use std::collections::HashMap;

    #[cfg(unix)]
    #[test]
    fn cluster_directories_are_created_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let home = temp.path().join("cluster").join("node1");
        let node = NodeConfig {
            id: "node1".to_string(),
            host: "127.0.0.1".to_string(),
            home_dir: home.to_string_lossy().to_string(),
            http_port: 20_000,
            bolt_port: 20_001,
            grpc_port: 20_002,
            raft_port: 20_003,
            env: HashMap::new(),
        };

        prepare_node_directories(&node).map_err(std::io::Error::other)?;

        for directory in [home, node.log_dir(), node.data_dir()] {
            assert_eq!(
                std::fs::metadata(directory)?.permissions().mode() & 0o777,
                0o700
            );
        }
        Ok(())
    }

    #[test]
    fn rollback_refuses_a_pid_file_ownership_change() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let current_pid = std::process::id();
        std::fs::write(
            temp.path().join("zeta4g.pid"),
            current_pid.saturating_add(1).to_string(),
        )?;
        let results = vec![NodeStartResult {
            node_id: "node1".to_string(),
            home_dir: temp.path().to_string_lossy().to_string(),
            success: false,
            pid: Some(current_pid),
            error: Some("injected failure".to_string()),
        }];

        let errors = cleanup_started_nodes(&results, 0);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("no longer owns its PID file"));
        assert!(zeta4g_server_lifecycle::is_process_running(current_pid));
        Ok(())
    }
}
