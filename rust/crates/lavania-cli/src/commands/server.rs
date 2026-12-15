//! `lavania-rs serve`, `lavania-rs mcp`, and `lavania-rs daemon start|stop|status` handlers.

use std::fs::{self, OpenOptions};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lavania_access::AccessError;
use lavania_capture::CaptureStatus;
use lavania_server::mcp::{
    load_or_init_owner_token, resolve_stdio_identity, serve_mcp_stdio_process, validate_bind_host,
    McpError, McpRuntime,
};
use lavania_server::{ServerConfig, ServerError};
use serde::Serialize;

use crate::cli::{
    DaemonCommand, DaemonStartArgs, DaemonStatusArgs, DaemonStopArgs, McpArgs, ServeArgs,
};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::print_json;

/// Dedicated Rust daemon PID filename (isolated from legacy Python daemon PID files).
pub const PID_FILENAME: &str = "lavania-rs.pid";
/// Dedicated Rust daemon log filename for detached `daemon start` runs.
pub const LOG_FILENAME: &str = "lavania-rs.log";

#[derive(Debug, Serialize)]
struct DaemonStartResponse {
    started: bool,
    already_running: bool,
    running: bool,
    pid: u32,
    host: String,
    port: u16,
    capture_enabled: bool,
    pid_file: String,
    log_file: String,
    data_dir: String,
}

#[derive(Debug, Serialize)]
struct DaemonStopResponse {
    stopped: bool,
    was_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    port: u16,
    pid_file: String,
    data_dir: String,
}

#[derive(Debug, Serialize)]
struct DaemonStatusResponse {
    running: bool,
    stale_pid_cleaned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    port: u16,
    port_listening: bool,
    pid_file: String,
    log_file: String,
    data_dir: String,
    capture: CaptureStatus,
}

/// Execute `lavania-rs serve` (unified SwiftUI control plane + Constellation + Scoped `POST /mcp`).
pub async fn run_serve(ctx: &RunContext<'_>, args: &ServeArgs) -> Result<(), CliError> {
    if args.port == 0 {
        return Err(CliError::InvalidInput(
            "--port must be a non-zero TCP port (1..=65535)".to_string(),
        ));
    }

    let config = ServerConfig {
        host: args.host.clone(),
        port: args.port,
        data_dir: ctx.data_dir.to_path_buf(),
        assets_dir: args.assets_dir.clone(),
        allow_non_loopback: args.allow_non_loopback,
        enable_capture: !args.no_capture,
        compact_interval_secs: args.compact_interval_secs,
    };

    lavania_server::serve(config)
        .await
        .map_err(map_server_error)
}

/// Execute `lavania-rs mcp` (newline-delimited JSON-RPC 2.0 over stdio).
pub async fn run_mcp(ctx: &RunContext<'_>, args: &McpArgs) -> Result<(), CliError> {
    let owner_token = load_or_init_owner_token(ctx.data_dir).map_err(map_mcp_error)?;
    let runtime =
        Arc::new(McpRuntime::open(ctx.data_dir.to_path_buf(), owner_token).map_err(map_mcp_error)?);

    let agent_id = args.effective_agent_id();
    let token = args.effective_token();

    let identity = resolve_stdio_identity(&runtime, token.as_deref(), agent_id.as_deref())
        .map_err(|err| map_access_error(err, agent_id.clone(), "mcp"))?;

    tracing::info!(
        data_dir = %ctx.data_dir.display(),
        agent_id = ?agent_id,
        "starting lavania-rs MCP stdio server"
    );

    serve_mcp_stdio_process(runtime, identity)
        .await
        .map_err(map_mcp_error)
}

/// Execute `lavania-rs daemon <start|stop|status>`.
pub async fn run_daemon(ctx: &RunContext<'_>, command: &DaemonCommand) -> Result<(), CliError> {
    match command {
        DaemonCommand::Start(args) => run_daemon_start(ctx, args).await,
        DaemonCommand::Stop(args) => run_daemon_stop(ctx, args).await,
        DaemonCommand::Status(args) => run_daemon_status(ctx, args),
    }
}

/// Start the background `lavania-rs` daemon (shared by `start` and `daemon start`).
pub async fn run_daemon_start(
    ctx: &RunContext<'_>,
    args: &DaemonStartArgs,
) -> Result<(), CliError> {
    if args.port == 0 {
        return Err(CliError::InvalidInput(
            "--port must be a non-zero TCP port (1..=65535)".to_string(),
        ));
    }
    validate_bind_host(&args.host, args.allow_non_loopback).map_err(map_mcp_error)?;

    lavania_server::ensure_private_dir(ctx.data_dir).map_err(map_server_error)?;
    // Ensure a 256-bit `LAVANIA_LOCAL_API_TOKEN` exists in `<data_dir>/env` (`0600`) when absent.
    let _ = lavania_server::load_or_create_owner_token(ctx.data_dir).map_err(map_server_error)?;

    let pid_file = ctx.data_dir.join(PID_FILENAME);
    let log_file = ctx.data_dir.join(LOG_FILENAME);

    // Check whether an existing daemon tracked by `lavania-rs.pid` is already alive.
    if let Some(existing_pid) = read_pid_file(&pid_file)? {
        if is_pid_alive(existing_pid) {
            let resp = DaemonStartResponse {
                started: false,
                already_running: true,
                running: true,
                pid: existing_pid,
                host: args.host.clone(),
                port: args.port,
                capture_enabled: !args.no_capture,
                pid_file: pid_file.display().to_string(),
                log_file: log_file.display().to_string(),
                data_dir: ctx.data_dir.display().to_string(),
            };
            return emit_daemon_start(ctx, &resp);
        }
        // Stale PID file from a previously terminated process.
        let _ = fs::remove_file(&pid_file);
    }

    let exe = std::env::current_exe()?;
    let log_stdout = open_log_file(&log_file)?;
    let log_stderr = log_stdout.try_clone()?;

    let mut cmd = ProcessCommand::new(exe);
    cmd.arg("--data-dir")
        .arg(ctx.data_dir)
        .arg("serve")
        .arg("--host")
        .arg(&args.host)
        .arg("--port")
        .arg(args.port.to_string())
        .arg("--compact-interval-secs")
        .arg(args.compact_interval_secs.to_string());
    if let Some(assets) = &args.assets_dir {
        cmd.arg("--assets-dir").arg(assets);
    }
    if args.no_capture {
        cmd.arg("--no-capture");
    }
    if args.allow_non_loopback {
        cmd.arg("--allow-non-loopback");
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_stdout))
        .stderr(Stdio::from(log_stderr));

    let mut child = cmd.spawn()?;
    let pid = child.id();
    write_pid_file(&pid_file, pid)?;

    // Wait briefly until the listening port responds or the child exits unexpectedly.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            let _ = fs::remove_file(&pid_file);
            return Err(CliError::Unavailable(format!(
                "lavania-rs daemon exited immediately with status {status}; see {}",
                log_file.display()
            )));
        }
        if probe_tcp_listening(&args.host, args.port) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let resp = DaemonStartResponse {
        started: true,
        already_running: false,
        running: is_pid_alive(pid),
        pid,
        host: args.host.clone(),
        port: args.port,
        capture_enabled: !args.no_capture,
        pid_file: pid_file.display().to_string(),
        log_file: log_file.display().to_string(),
        data_dir: ctx.data_dir.display().to_string(),
    };

    emit_daemon_start(ctx, &resp)
}

/// Stop the running background `lavania-rs` daemon (shared by `stop` and `daemon stop`).
pub async fn run_daemon_stop(ctx: &RunContext<'_>, args: &DaemonStopArgs) -> Result<(), CliError> {
    let pid_file = ctx.data_dir.join(PID_FILENAME);
    let Some(pid) = read_pid_file(&pid_file)? else {
        let resp = DaemonStopResponse {
            stopped: true,
            was_running: false,
            pid: None,
            port: args.port,
            pid_file: pid_file.display().to_string(),
            data_dir: ctx.data_dir.display().to_string(),
        };
        return emit_daemon_stop(ctx, &resp);
    };

    let was_running = is_pid_alive(pid);
    if was_running {
        send_signal(pid, "-TERM")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && is_pid_alive(pid) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if is_pid_alive(pid) {
            let _ = send_signal(pid, "-KILL");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    let _ = fs::remove_file(&pid_file);

    let resp = DaemonStopResponse {
        stopped: !is_pid_alive(pid),
        was_running,
        pid: Some(pid),
        port: args.port,
        pid_file: pid_file.display().to_string(),
        data_dir: ctx.data_dir.display().to_string(),
    };
    emit_daemon_stop(ctx, &resp)
}

/// Report live status of the background `lavania-rs` daemon (shared by `status` and `daemon status`).
pub fn run_daemon_status(ctx: &RunContext<'_>, args: &DaemonStatusArgs) -> Result<(), CliError> {
    let pid_file = ctx.data_dir.join(PID_FILENAME);
    let log_file = ctx.data_dir.join(LOG_FILENAME);

    let mut stale_pid_cleaned = false;
    let mut pid = read_pid_file(&pid_file)?;
    let running = match pid {
        Some(p) if is_pid_alive(p) => true,
        Some(_) => {
            let _ = fs::remove_file(&pid_file);
            stale_pid_cleaned = true;
            pid = None;
            false
        }
        None => false,
    };

    let port_listening = probe_tcp_listening("127.0.0.1", args.port);
    let capture = CaptureStatus {
        running,
        paused: !running,
        ocr_enabled: false,
        ingested_count: 0,
        skipped_count: 0,
    };

    let resp = DaemonStatusResponse {
        running,
        stale_pid_cleaned,
        pid,
        port: args.port,
        port_listening,
        pid_file: pid_file.display().to_string(),
        log_file: log_file.display().to_string(),
        data_dir: ctx.data_dir.display().to_string(),
        capture,
    };

    if ctx.json {
        return print_json(&resp);
    }

    if resp.running {
        println!(
            "lavania-rs daemon is running (pid={}, port={}, listening={}).",
            resp.pid.unwrap_or_default(),
            resp.port,
            resp.port_listening
        );
    } else if resp.stale_pid_cleaned {
        println!("lavania-rs daemon is stopped (cleaned stale PID file).");
    } else {
        println!("lavania-rs daemon is stopped.");
    }
    println!("  PID File : {}", resp.pid_file);
    println!("  Log File : {}", resp.log_file);
    Ok(())
}

fn emit_daemon_start(ctx: &RunContext<'_>, resp: &DaemonStartResponse) -> Result<(), CliError> {
    if ctx.json {
        return print_json(resp);
    }
    if resp.already_running {
        println!(
            "lavania-rs daemon is already running (pid={}, {}:{}).",
            resp.pid, resp.host, resp.port
        );
    } else {
        println!(
            "Started lavania-rs daemon (pid={}, {}:{}).",
            resp.pid, resp.host, resp.port
        );
    }
    println!("  PID File : {}", resp.pid_file);
    println!("  Log File : {}", resp.log_file);
    Ok(())
}

fn emit_daemon_stop(ctx: &RunContext<'_>, resp: &DaemonStopResponse) -> Result<(), CliError> {
    if ctx.json {
        return print_json(resp);
    }
    if resp.was_running {
        println!(
            "Stopped lavania-rs daemon (pid={}).",
            resp.pid.unwrap_or_default()
        );
    } else {
        println!("lavania-rs daemon was not running.");
    }
    Ok(())
}

fn read_pid_file(path: &Path) -> Result<Option<u32>, CliError> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<u32>() {
        Ok(pid) if pid > 0 => Ok(Some(pid)),
        _ => Ok(None),
    }
}

fn write_pid_file(path: &Path, pid: u32) -> Result<(), CliError> {
    let tmp_path = temp_sibling(path);
    fs::write(&tmp_path, format!("{pid}\n"))?;
    set_owner_only_permissions(&tmp_path)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(PID_FILENAME);
    path.with_file_name(format!(".{name}.tmp.{}", std::process::id()))
}

fn open_log_file(path: &Path) -> Result<fs::File, CliError> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    set_owner_only_permissions(path)?;
    Ok(file)
}

fn probe_tcp_listening(host: &str, port: u16) -> bool {
    let target_host = if host.eq_ignore_ascii_case("localhost") || host == "0.0.0.0" {
        "127.0.0.1"
    } else {
        host
    };
    let Ok(addr) = format!("{target_host}:{port}").parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    ProcessCommand::new("kill")
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_pid_alive(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
fn send_signal(pid: u32, signal: &str) -> Result<(), CliError> {
    let status = ProcessCommand::new("kill")
        .args([signal, &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        tracing::debug!(pid, signal, "kill returned non-zero status");
    }
    Ok(())
}

#[cfg(not(unix))]
fn send_signal(_pid: u32, _signal: &str) -> Result<(), CliError> {
    Err(CliError::Unavailable(
        "daemon signal control is only implemented on Unix platforms".to_string(),
    ))
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

fn map_server_error(err: ServerError) -> CliError {
    match err {
        ServerError::NonLoopbackBindRejected(host) => CliError::InvalidInput(format!(
            "refusing to bind non-loopback host '{host}' without --allow-non-loopback"
        )),
        ServerError::Io(e) => CliError::Io(e),
        ServerError::Store(e) => CliError::from(e),
        ServerError::Access(e) => map_access_error(e, None, "serve"),
        ServerError::Privacy(e) => CliError::Privacy(e),
        ServerError::Memory(e) => CliError::from(e),
        ServerError::Json(e) => CliError::Json(e),
    }
}

fn map_mcp_error(err: McpError) -> CliError {
    match err {
        McpError::Store(e) => CliError::from(e),
        McpError::Access(e) => map_access_error(e, None, "mcp"),
        McpError::Io(e) => CliError::Io(e),
        McpError::Json(e) => CliError::Json(e),
        McpError::InvalidRequest(msg) => CliError::InvalidInput(msg),
    }
}

fn map_access_error(err: AccessError, agent_id: Option<String>, action: &str) -> CliError {
    match err {
        AccessError::Unauthorized(reason) | AccessError::Forbidden(reason) => {
            CliError::PolicyDenied {
                reason,
                agent_id,
                action: action.to_string(),
            }
        }
        AccessError::NotFound(msg) => CliError::NotFound(msg),
        AccessError::InvalidInput(msg) => CliError::InvalidInput(msg),
        AccessError::Store(e) => CliError::from(e),
        AccessError::Sqlite(e) => CliError::Store(lavania_store::StoreError::Sqlite(e)),
    }
}
