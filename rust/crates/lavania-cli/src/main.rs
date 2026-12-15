//! Binary entrypoint for `lavania-rs`.

#[tokio::main]
async fn main() {
    let exit_code = lavania_cli::run_from_env().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
