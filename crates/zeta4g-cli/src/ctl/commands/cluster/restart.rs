//! cluster restart 명령 구현
//!
//! 클러스터 노드들을 재시작합니다.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;
use zeta4g_common::RuntimeProfile;

use super::config::ClusterConfig;
use super::start::{cmd_cluster_start, preflight_cluster_nodes};
use super::stop::cmd_cluster_stop;
use crate::ctl::commands::start::find_server_binary;
use crate::ctl::utils::{is_process_running, kill_process, read_pid_file, remove_pid_file};

/// cluster restart 명령 실행
pub fn cmd_cluster_restart(
    config_path: PathBuf,
    server_path: Option<PathBuf>,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    rolling: bool,
    force: bool,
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
    if let Err(error) = config.validate() {
        eprintln!("Error: Invalid configuration: {error}");
        return ExitCode::FAILURE;
    }
    let server_bin = match find_server_binary(&config.cluster.edition, server_path.as_deref()) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) =
        preflight_cluster_nodes(&config, &config.nodes, &server_bin, no_auth, profile)
    {
        eprintln!("Error: Cluster security preflight failed: {error}");
        eprintln!("No node was started or stopped.");
        return ExitCode::FAILURE;
    }

    if rolling {
        rolling_restart(
            &config,
            &config_path,
            Some(&server_bin),
            no_auth,
            profile,
            force,
        )
    } else {
        full_restart(&config_path, Some(server_bin), no_auth, profile, force)
    }
}

/// 전체 재시작 (stop + start)
fn full_restart(
    config_path: &Path,
    server_path: Option<PathBuf>,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    force: bool,
) -> ExitCode {
    println!("Performing full cluster restart...");
    println!();

    // 먼저 전체 종료
    let stop_result = cmd_cluster_stop(config_path.to_path_buf(), force, None);

    if stop_result != ExitCode::SUCCESS {
        eprintln!("Error: Cluster restart aborted because shutdown failed");
        return ExitCode::FAILURE;
    }

    // 전체 시작
    cmd_cluster_start(
        config_path.to_path_buf(),
        server_path,
        no_auth,
        profile,
        None,
        false,
        false,
    )
}

/// 롤링 재시작 (한 번에 하나씩)
fn rolling_restart(
    config: &ClusterConfig,
    _config_path: &PathBuf,
    server_path: Option<&Path>,
    no_auth: bool,
    profile: Option<RuntimeProfile>,
    force: bool,
) -> ExitCode {
    println!("Performing rolling restart...");
    println!();

    // 서버 바이너리 찾기
    let server_bin = match find_server_binary(&config.cluster.edition, server_path) {
        Ok(path) => path,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let timeout_secs = config.startup.timeout_secs;
    let mut failed = false;
    let leader = match super::runtime::current_leader(config) {
        Ok(leader) => leader,
        Err(error) => {
            eprintln!("Error: Cannot begin rolling restart: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut restart_nodes = config.nodes.clone();
    restart_nodes.sort_by_key(|node| node.id == leader);

    for node in &restart_nodes {
        println!("Restarting node '{}'...", node.id);

        let home = PathBuf::from(&node.home_dir);

        // 1. 노드 종료
        if let Some(pid) = read_pid_file(&home)
            && is_process_running(pid)
        {
            println!("  Stopping (PID: {})...", pid);

            if force {
                kill_process(pid, true);
            } else {
                kill_process(pid, false);

                // Graceful 종료 대기
                let mut stopped = false;
                for _ in 0..60 {
                    // 30초
                    if !is_process_running(pid) {
                        stopped = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }

                if !stopped {
                    println!("  Graceful shutdown timed out, force killing...");
                    kill_process(pid, true);
                    thread::sleep(Duration::from_secs(1));
                }
            }

            let _ = remove_pid_file(&home);
        }

        // 2. 잠시 대기
        thread::sleep(Duration::from_secs(1));

        // 3. 노드 시작
        println!("  Starting...");
        let result = super::start::start_single_node_rolling(
            config,
            node,
            &server_bin,
            no_auth,
            profile,
            timeout_secs,
        );

        if !result {
            eprintln!("  Error: Failed to restart node '{}'", node.id);
            failed = true;
            // 롤링 재시작이므로 하나 실패해도 계속 진행하지 않음
            break;
        }

        println!("  \x1b[32mOK\x1b[0m");

        print!("  Waiting for Raft stabilization");
        match super::runtime::wait_for_leader_election(
            config,
            Duration::from_secs(timeout_secs),
            None,
        ) {
            Ok(current_leader) => println!(" OK ({current_leader})"),
            Err(error) => {
                println!(" FAILED");
                eprintln!("  Error: {error}");
                failed = true;
                break;
            }
        }
    }

    println!();
    if failed {
        eprintln!("Error: Rolling restart failed");
        ExitCode::FAILURE
    } else {
        println!("Rolling restart completed successfully");
        ExitCode::SUCCESS
    }
}
