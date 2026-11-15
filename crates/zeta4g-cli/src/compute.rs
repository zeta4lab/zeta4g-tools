//! Edition-neutral graph computing client.
//!
//! 분산 컴퓨팅 관리 CLI 도구 (gRPC 기반)
//!
//! ## 명령
//!
//! - `status`: 컴퓨팅 시스템 상태 조회
//! - `jobs`: 작업 목록 조회
//! - `submit`: 작업 제출
//! - `cancel`: 작업 취소
//! - `info`: 작업 상세 정보
//! - `workers`: 워커 목록 조회
//! - `algorithms`: 지원 알고리즘 목록
//!
//! ## 사용 예시
//!
//! ```bash
//! # 시스템 상태
//! z4g compute status
//!
//! # 작업 목록
//! z4g compute jobs
//!
//! # PageRank 작업 제출
//! z4g compute submit pregel pagerank --param damping_factor=0.85
//!
//! # 작업 정보
//! z4g compute info job-12345
//!
//! # 작업 취소
//! z4g compute cancel job-12345
//!
//! # 워커 목록
//! z4g compute workers
//!
//! # 지원 알고리즘
//! z4g compute algorithms
//! ```

use std::collections::HashMap;
use std::process::ExitCode;

use clap::{Args as ClapArgs, Subcommand};

use zeta4g_cli_grpc::{ComputingClient, GrpcClientConfig};

/// Zeta4G graph computing client.
#[derive(ClapArgs, Debug)]
#[command(author = "Zeta4G Team")]
#[command(about = "Graph Computing Management Tool (GX Edition)", long_about = None)]
#[command(version)]
pub struct Args {
    /// gRPC 서버 주소
    #[arg(
        short = 'a',
        long,
        env = "ZETA4G_GRPC_ADDRESS",
        default_value = "127.0.0.1:9046"
    )]
    address: String,

    /// 연결 타임아웃 (밀리초)
    #[arg(long, env = "ZETA4G_CONNECT_TIMEOUT", default_value_t = 5_000)]
    connect_timeout: u64,

    /// 요청 타임아웃 (밀리초)
    #[arg(long, env = "ZETA4G_REQUEST_TIMEOUT", default_value_t = 300_000)]
    request_timeout: u64,

    /// JSON 형식 출력
    #[arg(long)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// 컴퓨팅 시스템 상태 조회
    Status,

    /// 헬스체크
    Health,

    /// 작업 목록 조회
    Jobs {
        /// 상태 필터 (all, running, completed, failed, queued)
        #[arg(long, default_value = "all")]
        status: String,

        /// 최대 결과 수
        #[arg(long, default_value = "20")]
        limit: u32,

        /// 오프셋
        #[arg(long, default_value = "0")]
        offset: u32,
    },

    /// 작업 제출
    Submit {
        #[command(subcommand)]
        job_type: SubmitType,
    },

    /// 작업 취소
    Cancel {
        /// 작업 ID
        job_id: String,
    },

    /// 작업 상세 정보
    Info {
        /// 작업 ID
        job_id: String,
    },

    /// 워커 목록 조회
    Workers,

    /// 지원 알고리즘 목록
    Algorithms,
}

#[derive(Subcommand, Debug)]
enum SubmitType {
    /// Pregel 작업 제출
    Pregel {
        /// 알고리즘 이름 (pagerank, leiden, louvain, sssp)
        algorithm: String,

        /// 알고리즘 파라미터 (key=value 형식)
        #[arg(long, value_parser = parse_param)]
        param: Vec<(String, String)>,

        /// 최대 superstep 수
        #[arg(long)]
        max_supersteps: Option<u32>,
    },
}

fn parse_param(s: &str) -> Result<(String, String), String> {
    let parts: Vec<&str> = s.splitn(2, '=').collect();
    if parts.len() != 2 {
        return Err(format!(
            "Invalid parameter format: {}. Expected key=value",
            s
        ));
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

fn print_json(value: &serde_json::Value) -> Result<(), serde_json::Error> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn execute(args: Args) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Error: failed to create Tokio runtime: {error}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async { run(args).await })
}

async fn run(args: Args) -> ExitCode {
    let config = GrpcClientConfig::new(&args.address)
        .with_connect_timeout(args.connect_timeout)
        .with_request_timeout(args.request_timeout);

    match args.command {
        Command::Status => cmd_status(&config, args.json).await,
        Command::Health => cmd_health(&config, args.json).await,
        Command::Jobs {
            status,
            limit,
            offset,
        } => cmd_jobs(&config, &status, limit, offset, args.json).await,
        Command::Submit { job_type } => cmd_submit(&config, job_type, args.json).await,
        Command::Cancel { job_id } => cmd_cancel(&config, &job_id).await,
        Command::Info { job_id } => cmd_info(&config, &job_id, args.json).await,
        Command::Workers => cmd_workers(&config, args.json).await,
        Command::Algorithms => cmd_algorithms(&config, args.json).await,
    }
}

async fn cmd_status(config: &GrpcClientConfig, json: bool) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            eprintln!(
                "Hint: Make sure the server is running at {}",
                config.address
            );
            return ExitCode::FAILURE;
        }
    };

    match client.get_status().await {
        Ok(response) => {
            if json {
                let output = serde_json::json!({
                    "status": response.status,
                    "features": response.features,
                    "algorithms": response.algorithms.iter().map(|a| {
                        serde_json::json!({
                            "name": a.name,
                            "category": a.category,
                            "description": a.description
                        })
                    }).collect::<Vec<_>>(),
                    "partitioning_strategies": response.partitioning_strategies,
                    "graph_formats": response.graph_formats,
                    "storage_backends": response.storage_backends.iter().map(|s| {
                        serde_json::json!({
                            "name": s.name,
                            "available": s.available,
                            "description": s.description
                        })
                    }).collect::<Vec<_>>()
                });
                if let Err(error) = print_json(&output) {
                    eprintln!("Error: Failed to serialize response: {error}");
                    return ExitCode::FAILURE;
                }
            } else {
                println!("=== Computing System Status ===");
                println!("Status: {}", response.status);
                println!();
                println!("Features ({}):", response.features.len());
                for feature in &response.features {
                    println!("  - {}", feature);
                }
                println!();
                println!("Algorithms ({}):", response.algorithms.len());
                for algo in &response.algorithms {
                    println!(
                        "  - {} [{}]: {}",
                        algo.name, algo.category, algo.description
                    );
                }
                println!();
                println!("Partitioning Strategies:");
                for strategy in &response.partitioning_strategies {
                    println!("  - {}", strategy);
                }
                println!();
                println!("Graph Formats:");
                for format in &response.graph_formats {
                    println!("  - {}", format);
                }
                println!();
                println!("Storage Backends:");
                for backend in &response.storage_backends {
                    let status = if backend.available { "✓" } else { "✗" };
                    println!("  - {} [{}] {}", backend.name, status, backend.description);
                }
            }
            if response.status == "Available" {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn cmd_health(config: &GrpcClientConfig, json: bool) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match client.get_health().await {
        Ok(response) => {
            if json {
                let output = serde_json::json!({
                    "healthy": response.healthy,
                    "checks": response.checks.iter().map(|c| {
                        serde_json::json!({
                            "name": c.name,
                            "status": c.status
                        })
                    }).collect::<Vec<_>>()
                });
                if let Err(error) = print_json(&output) {
                    eprintln!("Error: Failed to serialize response: {error}");
                    return ExitCode::FAILURE;
                }
            } else {
                let status = if response.healthy {
                    "HEALTHY"
                } else {
                    "UNHEALTHY"
                };
                println!("=== Computing Health Check ===");
                println!("Overall: {}", status);
                println!();
                for check in &response.checks {
                    let icon = if check.status == "ok" { "✓" } else { "✗" };
                    println!("  [{}] {}: {}", icon, check.name, check.status);
                }
            }
            if response.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn cmd_jobs(
    config: &GrpcClientConfig,
    status_filter: &str,
    limit: u32,
    offset: u32,
    json: bool,
) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match client.list_jobs(status_filter, limit, offset).await {
        Ok(response) => {
            if json {
                let output = serde_json::json!({
                    "jobs": response.jobs.iter().map(|j| {
                        serde_json::json!({
                            "id": j.id,
                            "job_type": j.job_type,
                            "algorithm": j.algorithm,
                            "status": j.status,
                            "progress": j.progress,
                            "superstep": j.superstep,
                            "created_at": j.created_at
                        })
                    }).collect::<Vec<_>>(),
                    "total": response.total
                });
                if let Err(error) = print_json(&output) {
                    eprintln!("Error: Failed to serialize response: {error}");
                    return ExitCode::FAILURE;
                }
            } else if response.jobs.is_empty() {
                println!("No jobs found.");
            } else {
                println!(
                    "{:<36} {:<10} {:<12} {:<10} {:<10} {:<6}",
                    "JOB ID", "TYPE", "ALGORITHM", "STATUS", "PROGRESS", "STEP"
                );
                println!("{}", "-".repeat(90));
                for job in &response.jobs {
                    println!(
                        "{:<36} {:<10} {:<12} {:<10} {:<10} {:<6}",
                        job.id,
                        job.job_type,
                        job.algorithm,
                        job.status,
                        format!("{:.0}%", job.progress * 100.0),
                        job.superstep
                    );
                }
                println!();
                println!("Total: {} jobs", response.total);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn cmd_submit(config: &GrpcClientConfig, job_type: SubmitType, json: bool) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match job_type {
        SubmitType::Pregel {
            algorithm,
            param,
            max_supersteps,
        } => {
            let parameters: HashMap<String, String> = param.into_iter().collect();

            if !json {
                println!("Submitting Pregel job...");
                println!("  Algorithm: {}", algorithm);
                if !parameters.is_empty() {
                    println!("  Parameters: {:?}", parameters);
                }
                println!();
            }

            match client
                .submit_pregel(&algorithm, parameters, max_supersteps)
                .await
            {
                Ok(response) => {
                    if json {
                        let output = serde_json::json!({
                            "success": response.success,
                            "job_id": response.job_id,
                            "message": response.message,
                            "workers_allocated": response.workers_allocated
                        });
                        if let Err(error) = print_json(&output) {
                            eprintln!("Error: Failed to serialize response: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else if response.success {
                        println!("Job submitted successfully.");
                        println!("Job ID: {}", response.job_id);
                        println!("Workers allocated: {}", response.workers_allocated);
                        println!();
                        println!(
                            "Use 'z4g compute info {}' to check status.",
                            response.job_id
                        );
                    } else {
                        println!("Failed to submit job: {}", response.message);
                    }
                    if response.success {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            }
        }
    }
}

async fn cmd_cancel(config: &GrpcClientConfig, job_id: &str) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match client.cancel_job(job_id).await {
        Ok(response) => {
            if response.success {
                println!("Job '{}' cancelled successfully.", job_id);
                ExitCode::SUCCESS
            } else {
                eprintln!("Error: {}", response.message);
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn cmd_info(config: &GrpcClientConfig, job_id: &str, json: bool) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match client.get_job(job_id).await {
        Ok(response) => {
            if json {
                let output = serde_json::json!({
                    "id": response.id,
                    "job_type": response.job_type,
                    "algorithm": response.algorithm,
                    "status": response.status,
                    "progress": response.progress,
                    "superstep": response.superstep,
                    "total_supersteps": response.total_supersteps,
                    "created_at": response.created_at,
                    "started_at": response.started_at,
                    "completed_at": response.completed_at,
                    "error": response.error,
                    "metrics": {
                        "elapsed_time_ms": response.elapsed_time_ms,
                        "messages_sent": response.messages_sent,
                        "vertices_processed": response.vertices_processed,
                        "active_vertices": response.active_vertices,
                        "partition_vertex_counts": response.partition_vertex_counts,
                        "partition_edge_counts": response.partition_edge_counts,
                        "cross_partition_edges": response.cross_partition_edges,
                        "result_fingerprint": response.result_fingerprint
                    }
                });
                if let Err(error) = print_json(&output) {
                    eprintln!("Error: Failed to serialize response: {error}");
                    return ExitCode::FAILURE;
                }
            } else {
                println!("=== Job: {} ===", response.id);
                println!("Type: {}", response.job_type);
                println!("Algorithm: {}", response.algorithm);
                println!("Status: {}", response.status);
                println!("Progress: {:.0}%", response.progress * 100.0);
                println!("Superstep: {}", response.superstep);
                if let Some(total) = response.total_supersteps {
                    println!("Total Supersteps: {}", total);
                }
                println!("Created: {}", response.created_at);
                if let Some(started) = response.started_at {
                    println!("Started: {}", started);
                }
                if let Some(completed) = response.completed_at {
                    println!("Completed: {}", completed);
                }
                if let Some(error) = &response.error {
                    println!();
                    println!("Error: {}", error);
                }
                if let Some(elapsed_time_ms) = response.elapsed_time_ms {
                    println!();
                    println!("Metrics:");
                    println!("  Elapsed: {elapsed_time_ms} ms");
                    println!("  Messages: {}", response.messages_sent.unwrap_or_default());
                    println!(
                        "  Vertices processed: {}",
                        response.vertices_processed.unwrap_or_default()
                    );
                    println!(
                        "  Cross-partition edges: {}",
                        response.cross_partition_edges.unwrap_or_default()
                    );
                    if let Some(fingerprint) = &response.result_fingerprint {
                        println!("  Result fingerprint: {fingerprint}");
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn cmd_workers(config: &GrpcClientConfig, json: bool) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match client.list_workers().await {
        Ok(response) => {
            if json {
                let output = serde_json::json!({
                    "workers": response.workers.iter().map(|w| {
                        serde_json::json!({
                            "id": w.id,
                            "address": w.address,
                            "status": w.status,
                            "load": w.load,
                            "running_tasks": w.running_tasks,
                            "memory_used_mb": w.memory_used_mb,
                            "memory_total_mb": w.memory_total_mb
                        })
                    }).collect::<Vec<_>>(),
                    "total": response.total
                });
                if let Err(error) = print_json(&output) {
                    eprintln!("Error: Failed to serialize response: {error}");
                    return ExitCode::FAILURE;
                }
            } else if response.workers.is_empty() {
                println!("No workers found.");
            } else {
                println!(
                    "{:<20} {:<20} {:<10} {:<10} {:<10} {:<15}",
                    "ID", "ADDRESS", "STATUS", "LOAD", "TASKS", "MEMORY"
                );
                println!("{}", "-".repeat(90));
                for worker in &response.workers {
                    let memory = format!("{}/{}MB", worker.memory_used_mb, worker.memory_total_mb);
                    println!(
                        "{:<20} {:<20} {:<10} {:<10} {:<10} {:<15}",
                        worker.id,
                        worker.address,
                        worker.status,
                        format!("{:.0}%", worker.load * 100.0),
                        worker.running_tasks,
                        memory
                    );
                }
                println!();
                println!("Total: {} workers", response.total);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn cmd_algorithms(config: &GrpcClientConfig, json: bool) -> ExitCode {
    let mut client = match ComputingClient::connect(config).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: Failed to connect to server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    match client.list_algorithms().await {
        Ok(response) => {
            if json {
                let output = serde_json::json!({
                    "algorithms": response.algorithms.iter().map(|a| {
                        serde_json::json!({
                            "name": a.name,
                            "category": a.category,
                            "description": a.description,
                            "parameters": a.parameters.iter().map(|p| {
                                serde_json::json!({
                                    "name": p.name,
                                    "type": p.param_type,
                                    "required": p.required,
                                    "default": p.default_value,
                                    "description": p.description
                                })
                            }).collect::<Vec<_>>(),
                            "time_complexity": a.time_complexity,
                            "space_complexity": a.space_complexity,
                            "distributed": a.distributed
                        })
                    }).collect::<Vec<_>>(),
                    "count": response.count
                });
                if let Err(error) = print_json(&output) {
                    eprintln!("Error: Failed to serialize response: {error}");
                    return ExitCode::FAILURE;
                }
            } else {
                println!("=== Supported Algorithms ({}) ===", response.count);
                println!();
                for algo in &response.algorithms {
                    let dist_icon = if algo.distributed { "⚡" } else { "" };
                    println!("{} {} [{}]", dist_icon, algo.name, algo.category);
                    println!("  {}", algo.description);
                    println!(
                        "  Time: {}, Space: {}",
                        algo.time_complexity, algo.space_complexity
                    );
                    if !algo.parameters.is_empty() {
                        println!("  Parameters:");
                        for param in &algo.parameters {
                            let required = if param.required { "*" } else { "" };
                            let default = param
                                .default_value
                                .as_ref()
                                .map(|d| format!(" = {}", d))
                                .unwrap_or_default();
                            println!(
                                "    --param {}{}:{}{} - {}",
                                param.name, required, param.param_type, default, param.description
                            );
                        }
                    }
                    println!();
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    }
}
