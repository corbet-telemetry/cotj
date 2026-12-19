//! `cotj <subcommand> ...`: the journal's one command.
//!
//! | Subcommand | Job | Where |
//! |---|---|---|
//! | `verify` | is this log consistent? exit 0 consistent, 1 inconsistent, 2 unreadable | crate `verify`, module `cli` |
//!
//! The writer's intake and the upload are libraries (crates `intake` and `upload`); their
//! subcommands join this command when the deployment slice gives them their arguments.

use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: cotj verify <arguments> (cotj verify with no arguments prints its own)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |name: &str| std::env::var(name).ok();
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    let code = match args.split_first() {
        Some((sub, rest)) if sub == "verify" => verify::cli::run(rest, &env, &mut out, &mut err),
        _ => {
            let _ = writeln!(err, "{USAGE}");
            2
        }
    };
    let _ = out.flush();
    ExitCode::from(code)
}
