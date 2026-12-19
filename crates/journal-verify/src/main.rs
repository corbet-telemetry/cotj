//! `journal-verify [--origin <origin>] [--skip-records] --vkey <vkey | @file> <log dir>`
//!
//! Prints one `<reason>\t<detail>` line per finding, then one `recorded_gap\t<detail>` line per gap
//! the log itself records and one `conflict\t<detail>` line per conflict record (neither makes the
//! log inconsistent), then `consistent\tsize <n>` if there were no findings. Exit codes: 0 consistent, 1 inconsistent,
//! 2 unreadable (or a usage error).

use journal::note::Verifier;
use journal_verify::{Config, DirSource, verify};
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage: journal-verify [--origin <origin>] [--skip-records] --vkey <vkey | @file> <log dir>"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut origin, mut vkey, mut dir, mut check_records) = (None, None, None, true);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--origin" => origin = args.next(),
            "--vkey" => vkey = args.next(),
            "--skip-records" => check_records = false,
            _ if a.starts_with("--") => return usage(),
            _ => dir = Some(a),
        }
    }
    let (Some(vkey), Some(dir)) = (vkey, dir) else {
        return usage();
    };
    let vkey = match vkey.strip_prefix('@') {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(t) => t.trim().to_string(),
            Err(e) => {
                eprintln!("journal-verify: {path}: {e}");
                return ExitCode::from(2);
            }
        },
        None => vkey,
    };
    let verifier = match Verifier::from_vkey(&vkey) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("journal-verify: {e}");
            return ExitCode::from(2);
        }
    };
    // The key name is the log's origin (C2SP recommends it); `--origin` overrides.
    let origin = origin.unwrap_or_else(|| vkey.split('+').next().unwrap_or_default().to_string());
    let config = Config {
        origin,
        verifier,
        check_records,
    };
    match verify(&DirSource(dir.into()), &config) {
        Ok(report) => {
            for f in &report.findings {
                println!("{}\t{}", f.reason, f.detail);
            }
            for n in &report.notes {
                println!("{}\t{}", n.reason, n.detail);
            }
            for g in &report.recorded_gaps {
                println!("recorded_gap\t{g}");
            }
            for c in &report.conflicts {
                println!("conflict\t{c}");
            }
            if report.findings.is_empty() {
                println!("consistent\tsize {}", report.size.unwrap_or(0));
            }
            ExitCode::from(report.exit_code() as u8)
        }
        Err(e) => {
            eprintln!("journal-verify: unreadable: {e}");
            ExitCode::from(2)
        }
    }
}
