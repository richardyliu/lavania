//! Top-level command dispatcher for `lavania-rs`.

pub mod hardware;
pub mod index;
pub mod memory;
pub mod privacy;
pub mod search;
pub mod server;
pub mod vault;

use std::path::Path;

use crate::cli::{Cli, Command};
use crate::error::CliError;

/// Shared execution context passed to every command handler.
#[derive(Debug, Clone)]
pub struct RunContext<'a> {
    pub data_dir: &'a Path,
    pub json: bool,
}

/// Dispatch a parsed [`Cli`] invocation to its command handler.
pub async fn dispatch(cli: &Cli) -> Result<(), CliError> {
    let data_dir = cli.resolve_data_dir();
    let ctx = RunContext {
        data_dir: &data_dir,
        json: cli.json,
    };

    tracing::debug!(
        data_dir = %ctx.data_dir.display(),
        json = ctx.json,
        "dispatching lavania-rs command"
    );

    match &cli.command {
        Command::Query(args) => search::run_query(&ctx, args).await,
        Command::Timeline(args) => search::run_timeline(&ctx, args).await,
        Command::Evidence(args) => search::run_evidence(&ctx, args).await,
        Command::Privacy { command } => privacy::run_privacy(&ctx, command),
        Command::Vault { command } => vault::run_vault(&ctx, command),
        Command::Hardware => hardware::run_hardware(&ctx),
        Command::Index { command } => index::run_index(&ctx, command).await,
        Command::Serve(args) => server::run_serve(&ctx, args).await,
        Command::Mcp(args) => server::run_mcp(&ctx, args).await,
        Command::Start(args) => server::run_daemon_start(&ctx, args).await,
        Command::Stop(args) => server::run_daemon_stop(&ctx, args).await,
        Command::Status(args) => server::run_daemon_status(&ctx, args),
        Command::Daemon { command } => server::run_daemon(&ctx, command).await,
        Command::Model { command } => memory::run_model(&ctx, command).await,
        Command::Brief(args) => memory::run_brief(&ctx, args).await,
    }
}
