//! The `sn` program: reads the arguments, runs one command, and exits 0 on success, 1 on a refusal, 2 on a usage mistake.

use std::io::Write as _;
use std::process::ExitCode;

use clap::Parser as _;
use sneakernet_cli::Cli;
use sneakernet_cli::commands::{self, Context};
use sneakernet_cli::store::Store;

fn main() -> ExitCode {
    // clap says what was wrong with the arguments, and exits 2 (or 0 for --help and --version).
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(usage) => usage.exit(),
    };
    let stdout = std::io::stdout();
    let stdin = std::io::stdin();
    let (mut out, mut input) = (stdout.lock(), stdin.lock());
    let result = Store::locate().and_then(|store| commands::run(&mut Context { store, out: &mut out, input: &mut input }, cli.command));
    let _ = out.flush();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            eprintln!("{refusal}");
            ExitCode::from(1)
        }
    }
}
