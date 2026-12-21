//! `cotj <subcommand> ...`: the journal's one command.
//!
//! | Subcommand | Job | Where |
//! |---|---|---|
//! | `verify` | is this log consistent? exit 0 consistent, 1 inconsistent, 2 unreadable | crate `verify`, module `cli` |
//! | `serve` | the writer: intake socket + sign/upload loop in one process; SIGTERM exits 0 | module `cli` |
//! | `upload` | one upload pass and exit: 0 done, 1 permanent, 3 retry next pass | module `cli` |
//!
//! `verify` lives in crate `verify`; `serve`/`upload` live here (module `cli`), around the
//! `intake`, `store` and `upload` libraries.

mod cli;
mod limits;
mod secret;
mod signer;
mod wake;

use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: cotj <verify|serve|upload|--version|-V> <arguments> (each subcommand with no arguments prints its own)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |name: &str| std::env::var(name).ok();
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    let code = match args.as_slice() {
        [flag] if flag == "--version" || flag == "-V" => {
            let _ = writeln!(out, "cotj {}", env!("CARGO_PKG_VERSION"));
            0
        }
        [sub, rest @ ..] if sub == "verify" => verify::cli::run(rest, &env, &mut out, &mut err),
        [sub, rest @ ..] if sub == "serve" => cli::run_serve(rest, &env, &mut out, &mut err),
        [sub, rest @ ..] if sub == "upload" => cli::run_upload_cli(rest, &env, &mut out, &mut err),
        _ => {
            let _ = writeln!(err, "{USAGE}");
            2
        }
    };
    let _ = out.flush();
    ExitCode::from(code)
}
