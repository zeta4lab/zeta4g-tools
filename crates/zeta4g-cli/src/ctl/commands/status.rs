//! Status of a daemon launched by `z4g server start`.

use std::process::ExitCode;

use crate::ctl::utils::{
    check_bolt_handshake, check_health, check_http_ready, format_duration, get_log_path,
    get_pid_path, get_process_uptime, is_process_running, read_pid_file, remove_pid_file,
};

use super::runtime_state::{read_runtime_state, remove_runtime_state, runtime_state_path};

pub fn cmd_status(home: std::path::PathBuf) -> ExitCode {
    let pid = match read_pid_file(&home) {
        Some(pid) => pid,
        None => {
            if let Err(error) = remove_runtime_state(&home) {
                eprintln!("Error: {error}");
            }
            eprintln!("Zeta4G is not running");
            return ExitCode::FAILURE;
        }
    };

    if !is_process_running(pid) {
        if let Err(error) = remove_pid_file(&home) {
            eprintln!("Error: failed to remove stale PID file: {error}");
        }
        if let Err(error) = remove_runtime_state(&home) {
            eprintln!("Error: {error}");
        }
        eprintln!("Zeta4G is not running (stale process state removed)");
        return ExitCode::FAILURE;
    }

    let state = match read_runtime_state(&home) {
        Ok(state) if state.pid == pid => state,
        Ok(state) => {
            eprintln!(
                "Error: runtime state PID {} does not match running PID {pid}",
                state.pid
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let http_ready = check_http_ready(&state.http_host, state.http_port);
    let tcp_http = check_health(&state.http_host, state.http_port);
    let bolt_handshake = check_bolt_handshake(&state.bolt_host, state.bolt_port);
    let tcp_bolt = check_health(&state.bolt_host, state.bolt_port);
    let grpc_ready = check_health(&state.grpc_host, state.grpc_port);
    let uptime = get_process_uptime(pid);

    println!();
    println!("Zeta4G Server Status");
    println!("═══════════════════════════════════════════════════════");
    println!("  Edition:   {}", state.edition);
    println!(
        "  Status:    RUNNING ({})",
        if http_ready && bolt_handshake && grpc_ready {
            "\x1b[32mOK\x1b[0m"
        } else {
            "\x1b[31mUNHEALTHY\x1b[0m"
        }
    );
    println!("  PID:       {pid}");
    if let Some(uptime_secs) = uptime {
        println!("  Uptime:    {}", format_duration(uptime_secs));
    }
    println!();
    println!("Endpoints:");
    println!(
        "  HTTP:      http://{}:{} ({})",
        state.http_host,
        state.http_port,
        protocol_status(http_ready, tcp_http)
    );
    if let Some(port) = state.https_port {
        println!(
            "  HTTPS:     https://{}:{} ({})",
            state.https_host,
            port,
            if check_health(&state.https_host, port) {
                "\x1b[32mTCP OK\x1b[0m"
            } else {
                "\x1b[31mFAIL\x1b[0m"
            }
        );
    }
    println!(
        "  Bolt:      bolt://{}:{} ({})",
        state.bolt_host,
        state.bolt_port,
        protocol_status(bolt_handshake, tcp_bolt)
    );
    println!(
        "  gRPC:      {}:{} ({})",
        state.grpc_host,
        state.grpc_port,
        if grpc_ready {
            "\x1b[32mTCP OK\x1b[0m"
        } else {
            "\x1b[31mFAIL\x1b[0m"
        }
    );

    println!();
    println!("Files:");
    println!("  PID File:   {}", get_pid_path(&home).display());
    println!("  State File: {}", runtime_state_path(&home).display());
    println!("  Log File:   {}", get_log_path(&home).display());
    println!();

    if http_ready && bolt_handshake && grpc_ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn protocol_status(protocol_ready: bool, tcp_ready: bool) -> &'static str {
    if protocol_ready {
        "\x1b[32mOK\x1b[0m"
    } else if tcp_ready {
        "\x1b[33mTCP OK, PROTOCOL FAIL\x1b[0m"
    } else {
        "\x1b[31mFAIL\x1b[0m"
    }
}
