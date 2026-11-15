//! cluster init 명령 구현
//!
//! 클러스터 설정 파일(nodes.toml)을 생성합니다.

use std::path::PathBuf;
use std::process::ExitCode;

use super::config::ClusterConfig;

/// cluster init 명령 실행
pub fn cmd_cluster_init(
    nodes: usize,
    name: String,
    edition: String,
    base_dir: PathBuf,
    output: PathBuf,
    force: bool,
) -> ExitCode {
    // 노드 수 검증
    if nodes == 0 {
        eprintln!("Error: At least 1 node is required");
        return ExitCode::FAILURE;
    }

    if nodes > 9 {
        eprintln!("Error: Maximum 9 nodes supported");
        return ExitCode::FAILURE;
    }

    // HA 클러스터는 홀수 노드 권장
    if nodes > 1 && nodes.is_multiple_of(2) {
        eprintln!("Warning: Odd number of nodes (3, 5, 7) recommended for Raft consensus");
    }

    // 출력 파일 존재 확인
    if output.exists() && !force {
        eprintln!(
            "Error: Output file '{}' already exists. Use --force to overwrite.",
            output.display()
        );
        return ExitCode::FAILURE;
    }

    // 설정 생성
    let mut config = ClusterConfig::default_cluster(&name, nodes, &base_dir);
    config.cluster.edition = edition;

    // 검증
    if let Err(e) = config.validate() {
        eprintln!("Error: Invalid configuration: {}", e);
        return ExitCode::FAILURE;
    }

    // 파일 저장
    if let Err(e) = config.save(&output) {
        eprintln!("Error: Failed to write config file: {}", e);
        return ExitCode::FAILURE;
    }

    println!("Cluster configuration created: {}", output.display());
    println!();
    println!("Cluster: {}", config.cluster.name);
    println!("Edition: {}", config.cluster.edition);
    println!("Nodes:   {}", config.nodes.len());
    println!();

    // 노드 정보 출력
    println!(
        "{:<8} {:<15} {:<6} {:<6} {:<6} {:<6}",
        "ID", "Host", "HTTP", "Bolt", "gRPC", "Raft"
    );
    println!("{}", "-".repeat(60));

    for node in &config.nodes {
        println!(
            "{:<8} {:<15} {:<6} {:<6} {:<6} {:<6}",
            node.id, node.host, node.http_port, node.bolt_port, node.grpc_port, node.raft_port
        );
    }

    println!();
    println!("Next steps:");
    println!("  1. Edit {} if needed", output.display());
    println!(
        "  2. Start cluster: z4g cluster start -c {}",
        output.display()
    );

    ExitCode::SUCCESS
}
