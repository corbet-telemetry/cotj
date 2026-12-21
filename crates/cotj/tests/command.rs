//! The command itself: its subcommand, its exit codes and its output over the golden log.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::Command;

fn golden() -> (PathBuf, PathBuf) {
    let store = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../store/tests");
    (store.join("golden_log"), store.join("golden.vkey"))
}

fn cotj(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_cotj"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

#[test]
fn verify_reads_the_golden_log() {
    let (log, vkey) = golden();
    let vkey = format!("@{}", vkey.display());
    let (code, out) = cotj(&[
        "verify",
        "--skip-records",
        "--vkey",
        &vkey,
        log.to_str().unwrap(),
    ]);
    assert_eq!((code, out.as_str()), (0, "consistent\tsize 600\n"));
}

#[test]
fn no_subcommand_and_an_unknown_one_are_usage_errors() {
    assert_eq!(cotj(&[]).0, 2);
    assert_eq!(cotj(&["nothing"]).0, 2);
    assert_eq!(cotj(&["verify"]).0, 2);
}

#[test]
fn version_flags_print_version_and_exit_0() {
    let expected = format!("cotj {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(cotj(&["--version"]), (0, expected.clone()));
    assert_eq!(cotj(&["-V"]), (0, expected));
    assert_eq!(cotj(&["--version", "extra"]).0, 2);
}
