//! gRPC 기반 클러스터 관리 명령
//!
//! 실행 중인 클러스터 서버에 gRPC로 연결하여 상태 조회 및 관리를 수행합니다.

use std::process::ExitCode;

use tokio::runtime::Runtime;
use zeta4g_cli_grpc::cluster::{MembershipPhase, MembershipRole};
use zeta4g_cli_grpc::{ClusterClient, GrpcClientConfig};

fn print_json(value: &serde_json::Value) -> Result<(), serde_json::Error> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn membership_role_name(value: i32) -> &'static str {
    match MembershipRole::try_from(value) {
        Ok(MembershipRole::Voter) => "voter",
        Ok(MembershipRole::Learner) => "learner",
        Ok(MembershipRole::Unspecified) | Err(_) => "unspecified",
    }
}

fn membership_phase_name(value: i32) -> &'static str {
    match MembershipPhase::try_from(value) {
        Ok(MembershipPhase::Stable) => "stable",
        Ok(MembershipPhase::Joint) => "joint",
        Ok(MembershipPhase::Unspecified) | Err(_) => "unspecified",
    }
}

/// 클러스터 상태 조회 (gRPC)
pub fn cmd_info(address: &str, detailed: bool, json: bool) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => match client.get_status(detailed).await {
                Ok(status) => {
                    if json {
                        let nodes_json: Vec<_> = status
                            .nodes
                            .iter()
                            .map(|n| {
                                serde_json::json!({
                                    "id": n.id,
                                    "address": n.address,
                                    "role": n.role,
                                    "status": n.status,
                                })
                            })
                            .collect();
                        let shards_json: Vec<_> = status
                            .shards
                            .iter()
                            .map(|s| {
                                serde_json::json!({
                                    "shard_id": s.shard_id,
                                    "primary_node": s.primary_node,
                                    "replica_count": s.replica_count,
                                    "status": s.status,
                                })
                            })
                            .collect();
                        if let Err(error) = print_json(&serde_json::json!({
                            "cluster_id": status.cluster_id,
                            "status": status.status,
                            "leader_id": status.leader_id,
                            "total_nodes": status.total_nodes,
                            "healthy_nodes": status.healthy_nodes,
                            "total_shards": status.total_shards,
                            "active_shards": status.active_shards,
                            "nodes": nodes_json,
                            "shards": shards_json,
                        })) {
                            eprintln!("Error: Failed to serialize cluster status: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else {
                        println!("=== Cluster Status ===");
                        println!("Cluster ID: {}", status.cluster_id);
                        println!("Status: {}", status.status);
                        println!("Leader: {}", status.leader_id);
                        println!(
                            "Nodes: {} ({} healthy)",
                            status.total_nodes, status.healthy_nodes
                        );
                        println!(
                            "Shards: {} ({} active)",
                            status.total_shards, status.active_shards
                        );

                        if detailed && !status.nodes.is_empty() {
                            println!();
                            println!("=== Nodes ===");
                            for node in &status.nodes {
                                println!(
                                    "  {} ({}) - {} [{}]",
                                    node.id, node.address, node.role, node.status
                                );
                            }
                        }

                        if detailed && !status.shards.is_empty() {
                            println!();
                            println!("=== Shards ===");
                            for shard in &status.shards {
                                println!(
                                    "  Shard {}: primary={}, replicas={}, status={}",
                                    shard.shard_id,
                                    shard.primary_node,
                                    shard.replica_count,
                                    shard.status
                                );
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                eprintln!("Hint: Make sure the server is running at {}", address);
                ExitCode::FAILURE
            }
        }
    })
}

/// 노드 목록 조회 (gRPC)
pub fn cmd_nodes(address: &str, json: bool) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => match client.list_nodes().await {
                Ok(nodes) => {
                    if json {
                        let nodes_json: Vec<_> = nodes
                            .iter()
                            .map(|n| {
                                serde_json::json!({
                                    "id": n.id,
                                    "address": n.address,
                                    "role": n.role,
                                    "status": n.status,
                                    "uptime_seconds": n.uptime_seconds,
                                    "shards": n.shards,
                                })
                            })
                            .collect();
                        if let Err(error) = print_json(&serde_json::json!({
                            "nodes": nodes_json,
                        })) {
                            eprintln!("Error: Failed to serialize node list: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else if nodes.is_empty() {
                        println!("No nodes found in cluster.");
                    } else {
                        println!(
                            "{:<15} {:<25} {:<10} {:<10} {:<10}",
                            "ID", "ADDRESS", "ROLE", "STATUS", "UPTIME"
                        );
                        println!("{}", "-".repeat(75));
                        for node in &nodes {
                            let uptime = format_uptime(node.uptime_seconds);
                            println!(
                                "{:<15} {:<25} {:<10} {:<10} {:<10}",
                                node.id, node.address, node.role, node.status, uptime
                            );
                        }
                        println!();
                        println!("Total: {} nodes", nodes.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    })
}

fn mutation_metadata(
    status: &zeta4g_cli_grpc::cluster::MembershipStatusResponse,
    change_id: &str,
    idempotency_key: &str,
    request_digest: String,
) -> zeta4g_cli_grpc::cluster::MembershipMutationMetadata {
    zeta4g_cli_grpc::cluster::MembershipMutationMetadata {
        cluster_id: status.cluster_id.clone(),
        expected_term: status.term,
        expected_config_version: status.config_version,
        idempotency_key: idempotency_key.to_string(),
        change_id: change_id.to_string(),
        request_digest,
    }
}

fn mutation_exit(response: zeta4g_cli_grpc::cluster::MembershipChangeResponse) -> ExitCode {
    if response.success {
        println!("{}", response.message);
        println!("  change_id: {}", response.change_id);
        println!("  config_version: {}", response.config_version);
        println!("  committed_index: {}", response.committed_index);
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "Error: {}: {} (retryable={})",
            response.error_code, response.message, response.retryable
        );
        if !response.leader_address.is_empty() {
            eprintln!(
                "Leader: {} ({})",
                response.leader_id, response.leader_address
            );
        }
        ExitCode::FAILURE
    }
}

/// canonical membership 조회 (gRPC)
pub fn cmd_membership(address: &str, json: bool) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: Failed to create async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        let mut client = match ClusterClient::connect(&config).await {
            Ok(client) => client,
            Err(error) => {
                eprintln!("Error: Failed to connect to server: {error}");
                return ExitCode::FAILURE;
            }
        };
        match client.get_membership().await {
            Ok(status) => {
                let members = status
                    .members
                    .iter()
                    .map(|member| {
                        serde_json::json!({
                            "node_id": member.node_id,
                            "raft_address": member.raft_address,
                            "grpc_address": member.grpc_address,
                            "role": membership_role_name(member.role),
                            "match_index": member.match_index,
                            "applied_index": member.applied_index,
                            "lag": member.lag,
                            "canonical_state_matches": member.canonical_state_matches,
                        })
                    })
                    .collect::<Vec<_>>();
                if json {
                    if let Err(error) = print_json(&serde_json::json!({
                        "cluster_id": status.cluster_id,
                        "config_version": status.config_version,
                        "phase": membership_phase_name(status.phase),
                        "old_voters": status.old_voters,
                        "leader_id": status.leader_id,
                        "leader_address": status.leader_address,
                        "term": status.term,
                        "commit_index": status.commit_index,
                        "members": members,
                        "change": status.change.map(|change| serde_json::json!({
                            "change_id": change.change_id,
                            "operation": change.operation,
                            "target_node_id": change.target_node_id,
                            "started_config_version": change.started_config_version,
                            "committed_index": change.committed_index,
                        })),
                    })) {
                        eprintln!("Error: Failed to serialize membership: {error}");
                        return ExitCode::FAILURE;
                    }
                } else {
                    println!(
                        "cluster={} config={} term={} leader={} phase={}",
                        status.cluster_id,
                        status.config_version,
                        status.term,
                        status.leader_id,
                        membership_phase_name(status.phase)
                    );
                    for member in &status.members {
                        println!(
                            "{} role={} match={} applied={} lag={} raft={} grpc={}",
                            member.node_id,
                            membership_role_name(member.role),
                            member.match_index,
                            member.applied_index,
                            member.lag,
                            member.raft_address,
                            member.grpc_address
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        }
    })
}

/// durable membership 변경 결과 조회 (gRPC)
pub fn cmd_membership_change(address: &str, change_id: &str, json: bool) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: Failed to create async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        let mut client = match ClusterClient::connect(&config).await {
            Ok(client) => client,
            Err(error) => {
                eprintln!("Error: Failed to connect to server: {error}");
                return ExitCode::FAILURE;
            }
        };
        match client.get_membership_change(change_id).await {
            Ok(response) if json => {
                let change = response.change.map(|change| {
                    serde_json::json!({
                        "change_id": change.change_id,
                        "idempotency_key": change.idempotency_key,
                        "operation": change.operation,
                        "target_node_id": change.target_node_id,
                        "started_config_version": change.started_config_version,
                        "committed_index": change.committed_index,
                    })
                });
                if let Err(error) = print_json(&serde_json::json!({
                    "success": response.success,
                    "error_code": response.error_code,
                    "message": response.message,
                    "retryable": response.retryable,
                    "change_id": response.change_id,
                    "config_version": response.config_version,
                    "committed_index": response.committed_index,
                    "leader_id": response.leader_id,
                    "leader_address": response.leader_address,
                    "change": change,
                })) {
                    eprintln!("Error: Failed to serialize membership change: {error}");
                    return ExitCode::FAILURE;
                }
                if response.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Ok(response) => mutation_exit(response),
            Err(error) => {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        }
    })
}

/// learner 추가 (gRPC)
pub fn cmd_add_learner(
    address: &str,
    node_id: &str,
    raft_address: &str,
    grpc_address: &str,
    idempotency_key: &str,
    change_id: &str,
) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => {
                let status = match client.get_membership().await {
                    Ok(status) => status,
                    Err(error) => {
                        eprintln!("Error: {error}");
                        return ExitCode::FAILURE;
                    }
                };
                let metadata = mutation_metadata(
                    &status,
                    change_id,
                    idempotency_key,
                    format!("add-learner:{node_id}:{raft_address}:{grpc_address}"),
                );
                match client
                    .add_learner(metadata, node_id, raft_address, grpc_address)
                    .await
                {
                    Ok(response) => mutation_exit(response),
                    Err(error) => {
                        eprintln!("Error: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    })
}

/// learner 승격 (gRPC)
pub fn cmd_promote_learner(
    address: &str,
    node_id: &str,
    idempotency_key: &str,
    change_id: &str,
) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => {
                let status = match client.get_membership().await {
                    Ok(status) => status,
                    Err(error) => {
                        eprintln!("Error: {error}");
                        return ExitCode::FAILURE;
                    }
                };
                let metadata = mutation_metadata(
                    &status,
                    change_id,
                    idempotency_key,
                    format!("promote-learner:{node_id}"),
                );
                match client.promote_learner(metadata, node_id).await {
                    Ok(response) => mutation_exit(response),
                    Err(error) => {
                        eprintln!("Error: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    })
}

/// leadership 이전 (gRPC)
pub fn cmd_transfer_leader(
    address: &str,
    node_id: &str,
    idempotency_key: &str,
    change_id: &str,
) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: Failed to create async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        let mut client = match ClusterClient::connect(&config).await {
            Ok(client) => client,
            Err(error) => {
                eprintln!("Error: Failed to connect to server: {error}");
                return ExitCode::FAILURE;
            }
        };
        let status = match client.get_membership().await {
            Ok(status) => status,
            Err(error) => {
                eprintln!("Error: {error}");
                return ExitCode::FAILURE;
            }
        };
        let metadata = mutation_metadata(
            &status,
            change_id,
            idempotency_key,
            format!("transfer-leader:{node_id}"),
        );
        match client.transfer_leadership(metadata, node_id).await {
            Ok(response) => mutation_exit(response),
            Err(error) => {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        }
    })
}

/// 멤버 제거 (gRPC)
pub fn cmd_remove_member(
    address: &str,
    node_id: &str,
    idempotency_key: &str,
    change_id: &str,
) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: Failed to create async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        let mut client = match ClusterClient::connect(&config).await {
            Ok(client) => client,
            Err(error) => {
                eprintln!("Error: Failed to connect to server: {error}");
                return ExitCode::FAILURE;
            }
        };
        let status = match client.get_membership().await {
            Ok(status) => status,
            Err(error) => {
                eprintln!("Error: {error}");
                return ExitCode::FAILURE;
            }
        };
        let metadata = mutation_metadata(
            &status,
            change_id,
            idempotency_key,
            format!("remove-member:{node_id}:false"),
        );
        match client.remove_member(metadata, node_id, false, None).await {
            Ok(response) => mutation_exit(response),
            Err(error) => {
                eprintln!("Error: {error}");
                ExitCode::FAILURE
            }
        }
    })
}

/// 리밸런싱 (gRPC)
pub fn cmd_rebalance(
    address: &str,
    strategy: &str,
    dry_run: bool,
    max_concurrent: u32,
    json: bool,
) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    if !json {
        println!("=== Shard Rebalancing ===");
        println!("Strategy: {}", strategy);
        println!("Max concurrent moves: {}", max_concurrent);
        println!("Dry run: {}", dry_run);
        println!();
    }

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => match client.rebalance(strategy, dry_run, max_concurrent).await {
                Ok(mut stream) => {
                    let mut updates = Vec::new();
                    loop {
                        match stream.message().await {
                            Ok(Some(progress)) => {
                                if json {
                                    let planned_moves: Vec<_> = progress
                                        .planned_moves
                                        .iter()
                                        .map(|movement| {
                                            serde_json::json!({
                                                "shard_id": movement.shard_id,
                                                "from_node": movement.from_node,
                                                "to_node": movement.to_node,
                                                "status": movement.status,
                                                "bytes_transferred": movement.bytes_transferred,
                                                "total_bytes": movement.total_bytes,
                                            })
                                        })
                                        .collect();
                                    let completed_moves: Vec<_> = progress
                                        .completed_moves
                                        .iter()
                                        .map(|movement| {
                                            serde_json::json!({
                                                "shard_id": movement.shard_id,
                                                "from_node": movement.from_node,
                                                "to_node": movement.to_node,
                                                "status": movement.status,
                                                "bytes_transferred": movement.bytes_transferred,
                                                "total_bytes": movement.total_bytes,
                                            })
                                        })
                                        .collect();
                                    updates.push(serde_json::json!({
                                        "job_id": progress.job_id,
                                        "status": progress.status,
                                        "stage": progress.stage,
                                        "progress_percent": progress.progress_percent,
                                        "shards_moved": progress.shards_moved,
                                        "total_moves": progress.total_moves,
                                        "planned_moves": planned_moves,
                                        "completed_moves": completed_moves,
                                        "message": progress.message,
                                        "duration_ms": progress.duration_ms,
                                    }));
                                } else {
                                    println!(
                                        "[{:.0}%] {}: {}",
                                        progress.progress_percent,
                                        progress.stage,
                                        progress.message.unwrap_or_default()
                                    );
                                }
                            }
                            Ok(None) => break,
                            Err(error) => {
                                eprintln!("Error: Rebalance stream failed: {error}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }

                    if json {
                        match serde_json::to_string_pretty(&serde_json::json!({
                            "strategy": strategy,
                            "dry_run": dry_run,
                            "updates": updates,
                        })) {
                            Ok(output) => println!("{output}"),
                            Err(error) => {
                                eprintln!("Error: Failed to serialize rebalance result: {error}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    })
}

/// 헬스 체크 (gRPC)
pub fn cmd_health(address: &str, json: bool) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => match client.get_health().await {
                Ok(health) => {
                    if json {
                        let checks_json: Vec<_> = health
                            .checks
                            .iter()
                            .map(|c| {
                                serde_json::json!({
                                    "name": c.name,
                                    "status": c.status,
                                    "message": c.message,
                                })
                            })
                            .collect();
                        if let Err(error) = print_json(&serde_json::json!({
                            "status": health.status,
                            "checks": checks_json,
                        })) {
                            eprintln!("Error: Failed to serialize cluster health: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else {
                        println!("=== Cluster Health ===");
                        println!("Status: {}", health.status);
                        println!();
                        if !health.checks.is_empty() {
                            println!("Health Checks:");
                            for check in &health.checks {
                                let icon = match check.status.as_str() {
                                    "pass" => "[OK]",
                                    "warn" => "[WARN]",
                                    "fail" => "[FAIL]",
                                    _ => "[??]",
                                };
                                println!("  {} {} - {}", icon, check.name, check.message);
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    })
}

/// Raft 상태 조회 (gRPC)
pub fn cmd_raft(address: &str, json: bool) -> ExitCode {
    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Error: Failed to create async runtime: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let config = GrpcClientConfig::new(address);
    rt.block_on(async {
        match ClusterClient::connect(&config).await {
            Ok(mut client) => match client.get_raft_status().await {
                Ok(raft) => {
                    if json {
                        let peers_json: Vec<_> = raft
                            .peers
                            .iter()
                            .map(|p| {
                                serde_json::json!({
                                    "node_id": p.node_id,
                                    "match_index": p.match_index,
                                    "next_index": p.next_index,
                                    "state": p.state,
                                    "last_contact_ms": p.last_contact_ms,
                                })
                            })
                            .collect();
                        if let Err(error) = print_json(&serde_json::json!({
                            "state": raft.state,
                            "current_term": raft.current_term,
                            "leader_id": raft.leader_id,
                            "commit_index": raft.commit_index,
                            "last_applied": raft.last_applied,
                            "log_length": raft.log_length,
                            "transport_generation": raft.transport_generation,
                            "transport_max_connection_age_seconds":
                                raft.transport_max_connection_age_seconds,
                            "peers": peers_json,
                        })) {
                            eprintln!("Error: Failed to serialize Raft status: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else {
                        println!("=== Raft Status ===");
                        println!("State: {}", raft.state);
                        println!("Current term: {}", raft.current_term);
                        println!("Leader: {}", raft.leader_id);
                        println!("Commit index: {}", raft.commit_index);
                        println!("Last applied: {}", raft.last_applied);
                        println!("Log length: {}", raft.log_length);
                        println!("Transport generation: {}", raft.transport_generation);
                        println!(
                            "Transport maximum connection age: {}s",
                            raft.transport_max_connection_age_seconds
                        );

                        if !raft.peers.is_empty() {
                            println!();
                            println!("=== Peers ===");
                            for peer in &raft.peers {
                                println!(
                                    "  {} - match={}, next={}, state={}, last_contact={}ms",
                                    peer.node_id,
                                    peer.match_index,
                                    peer.next_index,
                                    peer.state,
                                    peer.last_contact_ms
                                );
                            }
                        }

                        if let Some(cfg) = raft.config {
                            println!();
                            println!("=== Configuration ===");
                            println!("Election timeout: {} ms", cfg.election_timeout_ms);
                            println!("Heartbeat interval: {} ms", cfg.heartbeat_interval_ms);
                            println!("Snapshot threshold: {}", cfg.snapshot_threshold);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("Error: Failed to connect to server: {}", e);
                ExitCode::FAILURE
            }
        }
    })
}

/// 업타임 포맷팅
fn format_uptime(seconds: u64) -> String {
    if seconds < 60 {
        format!("{}s", seconds)
    } else if seconds < 3600 {
        format!("{}m", seconds / 60)
    } else if seconds < 86400 {
        format!("{}h", seconds / 3600)
    } else {
        format!("{}d", seconds / 86400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_enums_have_stable_operator_names() {
        assert_eq!(membership_role_name(MembershipRole::Voter as i32), "voter");
        assert_eq!(
            membership_role_name(MembershipRole::Learner as i32),
            "learner"
        );
        assert_eq!(
            membership_phase_name(MembershipPhase::Stable as i32),
            "stable"
        );
        assert_eq!(
            membership_phase_name(MembershipPhase::Joint as i32),
            "joint"
        );
        assert_eq!(membership_role_name(i32::MAX), "unspecified");
        assert_eq!(membership_phase_name(i32::MAX), "unspecified");
    }
}
