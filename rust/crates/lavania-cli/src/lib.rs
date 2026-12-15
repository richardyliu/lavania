//! Lavania Rust Core — Native `<15ms` Agent-First CLI (`lavania-rs`).

pub mod cli;
pub mod commands;
pub mod error;
pub mod output;
pub mod time_parse;

use std::ffi::OsString;

use clap::{error::ErrorKind, Parser};
use tracing_subscriber::EnvFilter;

use crate::cli::Cli;
use crate::error::{EXIT_ERROR, EXIT_OK};

/// Initialize structured diagnostic tracing strictly on `stderr`.
pub fn init_stderr_tracing(verbose: bool) {
    let default_level = if verbose { "debug" } else { "warn" };
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(env_filter)
        .with_target(false)
        .without_time()
        .try_init();
}

/// Parse arguments from the current process environment and execute `lavania-rs`.
pub async fn run_from_env() -> i32 {
    run_cli(std::env::args_os()).await
}

/// Parse arguments from an arbitrary iterator and execute `lavania-rs`,
/// returning the exact process exit code (`0 = ok`, `2 = policy denied`, `3 = error`).
pub async fn run_cli<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_requested = raw_args.iter().any(|arg| arg == "--json");

    let parsed = match Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let _ = err.print();
                return EXIT_OK;
            }
            _ => {
                if json_requested {
                    let cli_err = error::CliError::InvalidInput(err.to_string().trim().to_string());
                    cli_err.emit_stderr(true);
                } else {
                    let _ = err.print();
                }
                return EXIT_ERROR;
            }
        },
    };

    init_stderr_tracing(parsed.verbose);

    match commands::dispatch(&parsed).await {
        Ok(()) => EXIT_OK,
        Err(err) => {
            err.emit_stderr(parsed.json);
            err.exit_code()
        }
    }
}
