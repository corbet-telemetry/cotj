//! `cotj verify`: the command line of the verifier, as a function of its arguments and environment.
//!
//! `cotj verify [--origin <origin>] [--skip-records] [--result-dir <dir>] --vkey <vkey | @file> <log dir>`
//! `cotj verify [--origin <origin>] [--skip-records] [--write-result] [--result-dir <dir>] --vkey <vkey | @file> --s3 <endpoint>
//!  --bucket <bucket> [--prefix <prefix>] [--region <region>]`
//! `cotj verify [--origin <origin>] [--skip-records] [--write-result] [--result-dir <dir>] --vkey <vkey | @file> --store dir:<directory> --allow-dir-store`
//!
//! The `--s3` and `--store dir:` forms read the object store (every version of `checkpoint`
//! included); the S3 access key and secret come from the environment (`COT_S3_ACCESS_KEY`,
//! `COT_S3_SECRET_KEY`), never from the command line.
//!
//! Prints one `<reason>\t<detail>` line per finding, then one `recorded_gap\t<detail>` line per gap
//! the log itself records and one `conflict\t<detail>` line per conflict record (neither makes the
//! log inconsistent), then one `pending_tile\t<path>` line per tile an upload wrote before its
//! checkpoint (object store only), then `consistent\tsize <n>` if there were no findings, and
//! `result_written\tverify/<size>.json` when `--write-result` or `--result-dir` wrote a verify
//! result object. Exit codes: 0 consistent, 1 inconsistent, 2 unreadable (or a usage error).
//!
//! The binary `cotj` (crate `cotj`) calls [`run`]; tests call it with their own environment and
//! capture the output.

use crate::{
    Config, DirSource, ObjectSource, VERIFIER_VERSION, VerifyResult, verify, write_result,
};
use journal::note::Verifier;
use journal::record::Nanos;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use upload::{DirStore, S3Config, S3Store};

const USAGE: &str = "usage: cotj verify [--origin <origin>] [--skip-records] [--write-result] [--result-dir <dir>] --vkey <vkey | @file> (<log dir> | --s3 <endpoint> --bucket <bucket> [--prefix <p>] [--region <r>] | --store dir:<directory> --allow-dir-store)";

enum VerifyTarget {
    Dir(PathBuf),
    S3(S3Store),
    DirStore(DirStore),
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

fn strip_dir_store(v: &str) -> Result<PathBuf, String> {
    v.strip_prefix("dir:")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| format!("cotj verify: --store {v:?}: expected dir:<directory>"))
}

fn write_result_dir(result_dir: &Path, result: &VerifyResult) -> io::Result<String> {
    let bytes = result
        .to_canonical_json()
        .map_err(|e| io::Error::other(format!("encode verify result: {e}")))?;
    let verify_dir = result_dir.join("verify");
    fs::create_dir_all(&verify_dir)?;
    let key = format!("verify/{}.json", result.checkpoint.size);
    let dest = verify_dir.join(format!("{}.json", result.checkpoint.size));
    let tmp = verify_dir.join(format!(
        ".{}.json.{}.tmp",
        result.checkpoint.size,
        std::process::id()
    ));
    let write_res = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, &dest)?;
    fs::File::open(&verify_dir)?.sync_all()?;
    Ok(key)
}

/// Runs the command with the arguments after `verify`; `env` looks a variable up. Returns the exit
/// code.
pub fn run(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let mut args = args.iter().cloned().peekable();
    let (mut origin, mut vkey, mut dir, mut check_records) = (None, None, None, true);
    let (mut endpoint, mut bucket, mut prefix, mut region) = (None, None, String::new(), None);
    let (mut dir_store, mut allow_dir_store) = (None, false);
    let (mut do_write_result, mut result_dir) = (false, None);
    // The pre-existing value flags keep their old behaviour when a value is missing
    // or the next token is another flag: no value is taken (the flag is simply
    // unset, and --prefix falls back to the empty prefix), so invocations without
    // --write-result/--result-dir parse exactly as they did before those flags
    // existed. The same goes for a second positional <log dir>, which replaces
    // the first. Only the new flags (--store, --result-dir) require a value.
    while let Some(a) = args.next() {
        match a.as_str() {
            "--origin" => origin = take_value(&mut args),
            "--vkey" => vkey = take_value(&mut args),
            "--s3" => endpoint = take_value(&mut args),
            "--bucket" => bucket = take_value(&mut args),
            "--prefix" => prefix = take_value(&mut args).unwrap_or_default(),
            "--region" => region = take_value(&mut args),
            "--store" => match take_value(&mut args) {
                Some(v) => match strip_dir_store(&v) {
                    Ok(p) => dir_store = Some(p),
                    Err(e) => return fail(err, &e),
                },
                None => return fail(err, USAGE),
            },
            "--allow-dir-store" => allow_dir_store = true,
            "--write-result" => do_write_result = true,
            "--result-dir" => {
                let Some(v) = args.next() else {
                    return fail(err, USAGE);
                };
                result_dir = Some(PathBuf::from(v));
            }
            "--skip-records" => check_records = false,
            _ if a.starts_with("--") => return fail(err, USAGE),
            _ => dir = Some(a),
        }
    }
    let Some(vkey) = vkey else {
        return fail(err, USAGE);
    };
    let sources = usize::from(dir.is_some())
        + usize::from(endpoint.is_some())
        + usize::from(dir_store.is_some());
    if sources != 1 {
        return fail(err, USAGE);
    }
    if endpoint.is_some() != bucket.is_some() {
        return fail(err, USAGE);
    }
    if dir_store.is_some() && !allow_dir_store {
        return fail(err, "cotj verify: --store dir: needs --allow-dir-store");
    }
    if do_write_result && dir.is_some() {
        return fail(
            err,
            "cotj verify: --write-result requires --s3 or --store dir:, not a local log directory",
        );
    }
    let vkey = match vkey.strip_prefix('@') {
        Some(path) => match fs::read_to_string(path) {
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
    let target = match (dir, endpoint, bucket, dir_store) {
        (Some(dir), None, None, None) => VerifyTarget::Dir(dir.into()),
        (None, Some(endpoint), Some(bucket), None) => {
            let (Some(access_key), Some(secret_key)) =
                (env("COT_S3_ACCESS_KEY"), env("COT_S3_SECRET_KEY"))
            else {
                return fail(
                    err,
                    "cotj verify: COT_S3_ACCESS_KEY and COT_S3_SECRET_KEY are not set",
                );
            };
            VerifyTarget::S3(S3Store::new(S3Config {
                endpoint: endpoint.trim_end_matches('/').to_string(),
                bucket,
                prefix: prefix.trim_matches('/').to_string(),
                region: region.unwrap_or_else(|| "us-east-1".to_string()),
                access_key,
                secret_key,
            }))
        }
        (None, None, None, Some(store_dir)) => match DirStore::open(store_dir) {
            Ok(s) => VerifyTarget::DirStore(s),
            Err(e) => return fail(err, &format!("cotj verify: unreadable: {e}")),
        },
        _ => return fail(err, USAGE),
    };
    let result = match &target {
        VerifyTarget::Dir(d) => verify(&DirSource(d.clone()), &config),
        VerifyTarget::S3(s) => verify(&ObjectSource(s), &config),
        VerifyTarget::DirStore(s) => verify(&ObjectSource(s), &config),
    };
    let report = match result {
        Ok(r) => r,
        Err(e) => return fail(err, &format!("cotj verify: unreadable: {e}")),
    };
    let mut written_key: Option<String> = None;
    if do_write_result || result_dir.is_some() {
        match report.result_object(VERIFIER_VERSION, Nanos(now_ns())) {
            Some(res) => {
                if do_write_result {
                    let put = match &target {
                        VerifyTarget::S3(s) => write_result(s, &res),
                        VerifyTarget::DirStore(s) => write_result(s, &res),
                        VerifyTarget::Dir(_) => return fail(err, USAGE),
                    };
                    match put {
                        Ok(key) => written_key = Some(key),
                        Err(e) => return fail(err, &format!("cotj verify: write result: {e}")),
                    }
                }
                if let Some(rdir) = &result_dir {
                    match write_result_dir(rdir, &res) {
                        Ok(key) => written_key = Some(key),
                        Err(e) => return fail(err, &format!("cotj verify: write result: {e}")),
                    }
                }
            }
            None => {
                let _ = writeln!(
                    err,
                    "cotj verify: no verified signed checkpoint; no result written"
                );
            }
        }
    }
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
    if let Some(key) = written_key {
        let _ = writeln!(out, "result_written\t{key}");
    }
    report.exit_code() as u8
}

/// The next argument as a flag value, if it is one: a following `--…` token (or the end of
/// the arguments) is not a value, so the flag is left unset. This is the parsing the flags
/// had before `--write-result`/`--result-dir` existed, preserved so those invocations keep
/// their stdout, stderr and exit codes byte-identical.
fn take_value(
    args: &mut std::iter::Peekable<std::iter::Cloned<std::slice::Iter<'_, String>>>,
) -> Option<String> {
    match args.peek() {
        Some(v) if !v.starts_with("--") => args.next(),
        _ => None,
    }
}

fn fail(err: &mut dyn Write, text: &str) -> u8 {
    let _ = writeln!(err, "{text}");
    2
}
