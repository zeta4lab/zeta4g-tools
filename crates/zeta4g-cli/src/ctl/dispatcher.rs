//! 명령 디스패처
//!
//! CtlCommand를 Context 기반으로 실행합니다.

use std::process::ExitCode;

use crate::traits::Context;

use super::cli::{ClusterCommand, ConfigCommand, CtlCommand, ServiceCommand};
use super::commands;

impl CtlCommand {
    /// 명령 실행
    pub fn execute(&self, ctx: &Context) -> ExitCode {
        let home = ctx.home_dir.clone();

        match self {
            CtlCommand::Start {
                edition,
                server_path,
                host,
                http_port,
                bolt_port,
                grpc_port,
                timeout,
                replace,
                timezone,
                no_auth,
                profile,
            } => commands::cmd_start(
                home,
                edition.clone(),
                server_path.clone(),
                host.clone(),
                *http_port,
                *bolt_port,
                *grpc_port,
                *timeout,
                *replace,
                timezone.clone(),
                *no_auth,
                *profile,
            ),

            CtlCommand::Stop { force, timeout } => commands::cmd_stop(home, *force, *timeout),

            CtlCommand::Restart {
                edition,
                server_path,
                host,
                http_port,
                bolt_port,
                grpc_port,
                force,
                timezone,
                no_auth,
                profile,
            } => commands::cmd_restart(
                home,
                edition.clone(),
                server_path.clone(),
                host.clone(),
                *http_port,
                *bolt_port,
                *grpc_port,
                *force,
                timezone.clone(),
                *no_auth,
                *profile,
            ),

            CtlCommand::Status => commands::cmd_status(home),

            CtlCommand::Logs { follow, lines } => commands::cmd_logs(home, *follow, *lines),

            CtlCommand::Console {
                edition,
                server_path,
                host,
                http_port,
                bolt_port,
                grpc_port,
                replace,
                timezone,
                no_auth,
                profile,
            } => commands::cmd_console(
                home,
                edition.clone(),
                server_path.clone(),
                host.clone(),
                *http_port,
                *bolt_port,
                *grpc_port,
                *replace,
                timezone.clone(),
                *no_auth,
                *profile,
            ),

            CtlCommand::Config(cmd) => cmd.execute(&home),
            CtlCommand::Doctor { output } => commands::cmd_doctor(&home, output.as_deref()),
            CtlCommand::Service(cmd) => cmd.execute(&home),
            CtlCommand::Init {
                edition,
                force,
                clean,
                yes,
                generate_bootstrap_credential,
                bootstrap_output,
            } => commands::cmd_init(
                home,
                edition,
                *force,
                *clean,
                *yes,
                *generate_bootstrap_credential,
                bootstrap_output.as_deref(),
            ),
        }
    }

    /// 명령 이름
    pub fn name(&self) -> &'static str {
        match self {
            CtlCommand::Start { .. } => "start",
            CtlCommand::Stop { .. } => "stop",
            CtlCommand::Restart { .. } => "restart",
            CtlCommand::Status => "status",
            CtlCommand::Logs { .. } => "logs",
            CtlCommand::Console { .. } => "console",
            CtlCommand::Config(_) => "config",
            CtlCommand::Doctor { .. } => "doctor",
            CtlCommand::Service(_) => "service",
            CtlCommand::Init { .. } => "init",
        }
    }
}

impl ClusterCommand {
    /// 클러스터 명령 실행
    pub fn execute(&self) -> ExitCode {
        match self {
            ClusterCommand::Init {
                nodes,
                name,
                edition,
                base_dir,
                output,
                force,
            } => commands::cluster::cmd_cluster_init(
                *nodes,
                name.clone(),
                edition.clone(),
                base_dir.clone(),
                output.clone(),
                *force,
            ),

            ClusterCommand::Start {
                config,
                server_path,
                no_auth,
                profile,
                timeout,
                sequential,
                no_wait_leader,
            } => commands::cluster::cmd_cluster_start(
                config.clone(),
                server_path.clone(),
                *no_auth,
                *profile,
                *timeout,
                *sequential,
                *no_wait_leader,
            ),

            ClusterCommand::Stop {
                config,
                force,
                timeout,
            } => commands::cluster::cmd_cluster_stop(config.clone(), *force, *timeout),

            ClusterCommand::Restart {
                config,
                server_path,
                no_auth,
                profile,
                rolling,
                force,
            } => commands::cluster::cmd_cluster_restart(
                config.clone(),
                server_path.clone(),
                *no_auth,
                *profile,
                *rolling,
                *force,
            ),

            ClusterCommand::Status {
                config,
                json,
                verbose,
            } => commands::cluster::cmd_cluster_status(config.clone(), *json, *verbose),

            // gRPC 기반 명령
            ClusterCommand::Info {
                address,
                detailed,
                json,
            } => commands::cluster::cmd_info(address, *detailed, *json),

            ClusterCommand::Nodes { address, json } => commands::cluster::cmd_nodes(address, *json),

            ClusterCommand::Membership { address, json } => {
                commands::cluster::cmd_membership(address, *json)
            }

            ClusterCommand::MembershipChange {
                address,
                change_id,
                json,
            } => commands::cluster::cmd_membership_change(address, change_id, *json),

            ClusterCommand::AddLearner {
                address,
                node_id,
                raft_address,
                grpc_address,
                idempotency_key,
                change_id,
            } => commands::cluster::cmd_add_learner(
                address,
                node_id,
                raft_address,
                grpc_address,
                idempotency_key,
                change_id,
            ),

            ClusterCommand::PromoteLearner {
                address,
                node_id,
                idempotency_key,
                change_id,
            } => {
                commands::cluster::cmd_promote_learner(address, node_id, idempotency_key, change_id)
            }

            ClusterCommand::TransferLeader {
                address,
                node_id,
                idempotency_key,
                change_id,
            } => {
                commands::cluster::cmd_transfer_leader(address, node_id, idempotency_key, change_id)
            }

            ClusterCommand::RemoveMember {
                address,
                node_id,
                idempotency_key,
                change_id,
            } => commands::cluster::cmd_remove_member(address, node_id, idempotency_key, change_id),

            ClusterCommand::Rebalance {
                address,
                strategy,
                dry_run,
                max_concurrent,
                json,
            } => commands::cluster::cmd_rebalance(
                address,
                strategy,
                *dry_run,
                *max_concurrent,
                *json,
            ),

            ClusterCommand::Health { address, json } => {
                commands::cluster::cmd_health(address, *json)
            }

            ClusterCommand::Raft { address, json } => commands::cluster::cmd_raft(address, *json),
        }
    }
}

impl ConfigCommand {
    fn execute(&self, home: &std::path::Path) -> ExitCode {
        match self {
            ConfigCommand::Check { config } => commands::cmd_config_check(home, config.clone()),
            ConfigCommand::Show => commands::cmd_config_show(home),
            ConfigCommand::Init { edition, force } => {
                commands::cmd_config_init(home, edition.as_deref(), *force)
            }
        }
    }
}

impl ServiceCommand {
    fn execute(&self, home: &std::path::Path) -> ExitCode {
        let home = home.to_path_buf();
        match self {
            ServiceCommand::Install {
                name,
                user,
                server_path,
            } => commands::cmd_service_install(&home, name, user.clone(), server_path.as_deref()),
            ServiceCommand::Uninstall { name } => commands::cmd_service_uninstall(name),
            ServiceCommand::Status { name } => commands::cmd_service_status(name),
        }
    }
}
