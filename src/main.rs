use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;

use cryptolint::cli::Cli;

fn main() -> ExitCode {
    let mut args: Vec<OsString> = env::args_os().collect();

    // `cargo cryptolint ...` invokes the binary as `cargo-cryptolint cryptolint ...`.
    // Strip that leading subcommand name so the same CLI works when run directly.
    if args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy() == "cryptolint")
    {
        args.remove(1);
    }

    let cli = Cli::parse_from(args);

    match cryptolint::run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}
