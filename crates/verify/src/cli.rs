//! `cotj verify`: the command line of the verifier, as a function of its arguments and environment.
//!
//! `cotj verify [--origin <origin>] [--skip-records] --vkey <vkey | @file> <log dir>`
//! `cotj verify [--origin <origin>] [--skip-records] --vkey <vkey | @file> --s3 <endpoint>
//!  --bucket <bucket> [--prefix <prefix>] [--region <region>]`
//!
//! The second form reads the object store (every version of `checkpoint` included); the access
//! key and secret come from the environment (`COT_S3_ACCESS_KEY`, `COT_S3_SECRET_KEY`), never from
//! the command line.
//!
//! Prints one `<reason>\t<detail>` line per finding, then one `recorded_gap\t<detail>` line per gap
//! the log itself records and one `conflict\t<detail>` line per conflict record (neither makes the
//! log inconsistent), then one `pending_tile\t<path>` line per tile an upload wrote before its
//! checkpoint (object store only), then `consistent\tsize <n>` if there were no findings. Exit
//! codes: 0 consistent, 1 inconsistent, 2 unreadable (or a usage error).
//!
//! The binary `cotj` (crate `cotj`) calls [`run`]; tests call it with their own environment and
//! capture the output.

use crate::{Config, DirSource, ObjectSource, verify};
use journal::note::Verifier;
use std::io::Write;
use upload::{S3Config, S3Store};

const USAGE: &str = "usage: cotj verify [--origin <origin>] [--skip-records] --vkey <vkey | @file> (<log dir> | --s3 <endpoint> --bucket <bucket> [--prefix <p>] [--region <r>])";

/// Runs the command with the arguments after `verify`; `env` looks a variable up. Returns the exit
/// code.
pub fn run(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let mut args = args.iter().cloned();
    let (mut origin, mut vkey, mut dir, mut check_records) = (None, None, None, true);
    let (mut endpoint, mut bucket, mut prefix, mut region) = (None, None, String::new(), None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--origin" => origin = args.next(),
            "--vkey" => vkey = args.next(),
            "--s3" => endpoint = args.next(),
            "--bucket" => bucket = args.next(),
            "--prefix" => prefix = args.next().unwrap_or_default(),
            "--region" => region = args.next(),
            "--skip-records" => check_records = false,
            _ if a.starts_with("--") => return fail(err, USAGE),
            _ => dir = Some(a),
        }
    }
    let Some(vkey) = vkey else {
        return fail(err, USAGE);
    };
    if dir.is_some() == endpoint.is_some() {
        return fail(err, USAGE);
    }
    let vkey = match vkey.strip_prefix('@') {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(t) => t.trim().to_string(),
            Err(e) => return fail(err, &format!("cotj verify: {path}: {e}")),
        },
        None => vkey,
    };
    let verifier = match Verifier::from_vkey(&vkey) {
        Ok(v) => v,
        Err(e) => return fail(err, &format!("cotj verify: {e}")),
    };
    // The key name is the log's origin (C2SP recommends it); `--origin` overrides.
    let origin = origin.unwrap_or_else(|| vkey.split('+').next().unwrap_or_default().to_string());
    let config = Config {
        origin,
        verifier,
        check_records,
    };
    let result = match (dir, endpoint, bucket) {
        (Some(dir), None, _) => verify(&DirSource(dir.into()), &config),
        (None, Some(endpoint), Some(bucket)) => {
            let (Some(access_key), Some(secret_key)) =
                (env("COT_S3_ACCESS_KEY"), env("COT_S3_SECRET_KEY"))
            else {
                return fail(
                    err,
                    "cotj verify: COT_S3_ACCESS_KEY and COT_S3_SECRET_KEY are not set",
                );
            };
            let store = S3Store::new(S3Config {
                endpoint: endpoint.trim_end_matches('/').to_string(),
                bucket,
                prefix: prefix.trim_matches('/').to_string(),
                region: region.unwrap_or_else(|| "us-east-1".to_string()),
                access_key,
                secret_key,
            });
            verify(&ObjectSource(&store), &config)
        }
        _ => return fail(err, USAGE),
    };
    match result {
        Ok(report) => {
            for f in &report.findings {
                let _ = writeln!(out, "{}\t{}", f.reason, f.detail);
            }
            for n in &report.notes {
                let _ = writeln!(out, "{}\t{}", n.reason, n.detail);
            }
            for g in &report.recorded_gaps {
                let _ = writeln!(out, "recorded_gap\t{g}");
            }
            for c in &report.conflicts {
                let _ = writeln!(out, "conflict\t{c}");
            }
            for p in &report.pending_tiles {
                let _ = writeln!(out, "pending_tile\t{p}");
            }
            if report.findings.is_empty() {
                let _ = writeln!(out, "consistent\tsize {}", report.size.unwrap_or(0));
            }
            report.exit_code() as u8
        }
        Err(e) => fail(err, &format!("cotj verify: unreadable: {e}")),
    }
}

fn fail(err: &mut dyn Write, text: &str) -> u8 {
    let _ = writeln!(err, "{text}");
    2
}
