//! The verify wake `cotj serve` sends after a successful upload pass: one bounded
//! `command:` program invocation, mirroring the signer seam in [`crate::signer`].
//!
//! After an upload pass advances the remote signed size, the serve loop invokes the
//! program named by `--verify-wake command:<program>` with no arguments, writes exactly
//! one JSON line to its stdin, closes stdin, and bounds both its runtime
//! ([`crate::limits::VERIFY_WAKE_TIMEOUT`]) and its stdout
//! ([`crate::limits::VERIFY_WAKE_MAX_ANSWER_BYTES`]). The program's job — creating the
//! verifier Job through whatever API the deployment uses — is outside this repository;
//! this module holds no credential, endpoint or cluster name. A failed wake is reported
//! and never fatal: the next advancing upload sends a newer wake, which covers a lost one.

use crate::limits::{VERIFY_WAKE_MAX_ANSWER_BYTES, VERIFY_WAKE_TIMEOUT};
use journal::Hash;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The wake request type carried on the one line.
pub const WAKE_TYPE: &str = "corbet.cot.journal.verify/1.0";

/// Outcome of one wake attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    /// The program exited 0 having written at most the bounded answer.
    Sent,
    /// No `--verify-wake` configured; the serve loop behaves exactly as without the flag.
    Skipped,
    /// Spawn failure, non-zero exit, timeout, or over-long answer. Reported, never fatal.
    Failed(String),
}

/// The one wake request line for a signed checkpoint at `size` with `root`:
/// `{"wake":"corbet.cot.journal.verify/1.0","size":<size>,"root":"<64 lowercase hex>"}` plus a
/// newline. Built by hand from the validated parts (`size` is a `u64`, `root` formats as 64
/// lowercase hex digits through [`Hash`]); byte-stable for a given size/root.
pub fn wake_request(size: u64, root: &Hash) -> String {
    format!(
        "{{\"wake\":{WAKE_TYPE:?},\"size\":{size},\"root\":\"{}\"}}\n",
        root.to_hex()
    )
}

/// Send one wake carrying the signed checkpoint at `size`/`root`.
///
/// With no program configured the outcome is [`WakeOutcome::Skipped`] and nothing runs.
/// Otherwise the program is spawned with no arguments, the request line is written to its
/// stdin by a helper thread (so a program that never reads cannot block the caller past
/// the bound), its stdout is read through a bounded reader, and it is killed and reaped at
/// the timeout — the same discipline as [`crate::signer::run_command`], with the timeout
/// and answer bound from [`crate::limits`].
pub fn send_wake(program: Option<&str>, size: u64, root: &Hash) -> WakeOutcome {
    let Some(program) = program else {
        return WakeOutcome::Skipped;
    };
    run_wake_program(program, &wake_request(size, root), VERIFY_WAKE_TIMEOUT)
}

/// Run `program` with `text` on stdin under `timeout`; its stdout must be at most
/// [`VERIFY_WAKE_MAX_ANSWER_BYTES`] bytes and its exit status 0.
///
/// A timeout (or over-long answer) is [`WakeOutcome::Failed`]; a hung program is killed
/// (SIGKILL) and reaped, so the caller never waits past the bound.
pub fn run_wake_program(program: &str, text: &str, timeout: Duration) -> WakeOutcome {
    let mut child = match Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return WakeOutcome::Failed(format!("{program}: {e}")),
    };

    let stdin = child.stdin.take();
    let body = text.as_bytes().to_vec();
    let writer = std::thread::spawn(move || {
        if let Some(mut stdin) = stdin {
            let _ = stdin.write_all(&body);
            let _ = stdin.flush();
        }
    });

    let (tx, rx) = std::sync::mpsc::channel();
    let stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout {
            use std::io::Read;
            // Read at most one byte past the bound: a longer answer is a failure, not
            // memory to buffer.
            let _ = out
                .by_ref()
                .take((VERIFY_WAKE_MAX_ANSWER_BYTES + 1) as u64)
                .read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });

    // Poll try_wait at 10 ms, as the signer runner does: a fast program returns on the
    // first pass after it exits, and a hung one is killed at the bound.
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = writer.join();
                let _ = rx.recv_timeout(Duration::from_secs(1));
                let _ = reader.join();
                return WakeOutcome::Failed(format!("{program}: {e}"));
            }
        }
    };
    // The writer thread ends when stdin closes (or breaks). The reader thread ends at
    // stdout EOF — but a program killed at the bound can leave a grandchild holding the
    // pipe open, so on timeout it is only waited on briefly (a detached reader ends at
    // EOF once the grandchild exits; the bounded allocation is dropped with it). Waiting
    // for it to EOF would block the caller past the bound on the grandchild.
    let _ = writer.join();
    let answer = match status {
        Some(_) => rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default(),
        None => rx
            .recv_timeout(Duration::from_millis(100))
            .unwrap_or_default(),
    };
    if status.is_some() {
        let _ = reader.join();
    }

    let Some(status) = status else {
        return WakeOutcome::Failed("timeout".into());
    };
    if !status.success() {
        return WakeOutcome::Failed(format!("exit {}", status.code().unwrap_or(-1)));
    }
    if answer.len() > VERIFY_WAKE_MAX_ANSWER_BYTES {
        return WakeOutcome::Failed("answer too long".into());
    }
    WakeOutcome::Sent
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    /// The one wake program every case runs: a shell script whose behaviour is read from
    /// the `mode` file next to the symlink it is started through (`ok` | `fail` |
    /// `long` | `sleep`), so each case owns its mode and the cases can run in parallel.
    /// Written once, before any case starts it, so no case executes a file another
    /// thread still has open for writing.
    fn shared_program() -> &'static PathBuf {
        static PROGRAM: OnceLock<PathBuf> = OnceLock::new();
        PROGRAM.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("cotj-wake-unit-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let program = dir.join("wake-program");
            std::fs::write(
                &program,
                "#!/bin/sh\n\
                 mode=$(cat \"$(dirname \"$0\")/mode\" 2>/dev/null || echo ok)\n\
                 case \"$mode\" in\n\
                 fail) cat >/dev/null; exit 1 ;;\n\
                 long) cat >/dev/null; printf 'x%.0s' $(seq 1 5000); exit 0 ;;\n\
                 sleep) sleep 10 ;;\n\
                 *) cat >/dev/null; exit 0 ;;\n\
                 esac\n",
            )
            .unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            program
        })
    }

    /// A wake program behaving per `mode`, and its path (`command:`-less, exactly as
    /// `run_wake_program` spawns it).
    fn program_in_mode(name: &str, mode: &str) -> String {
        let dir =
            std::env::temp_dir().join(format!("cotj-wake-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("mode"), mode).unwrap();
        let link = dir.join("wake");
        std::os::unix::fs::symlink(shared_program(), &link).unwrap();
        link.to_string_lossy().into_owned()
    }

    const ROOT_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn root() -> Hash {
        Hash::from_hex(ROOT_HEX).unwrap()
    }

    #[test]
    fn request_bytes_are_exactly_the_documented_line() {
        assert_eq!(
            wake_request(17, &root()),
            format!(
                "{{\"wake\":\"corbet.cot.journal.verify/1.0\",\"size\":17,\"root\":\"{ROOT_HEX}\"}}\n"
            )
        );
        assert_eq!(
            wake_request(0, &Hash([0; 32])),
            "{\"wake\":\"corbet.cot.journal.verify/1.0\",\"size\":0,\"root\":\"\
             0000000000000000000000000000000000000000000000000000000000000000\"}\n"
        );
    }

    #[test]
    fn the_request_line_fits_the_committed_schema() {
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/corbet.cot.journal.verify-wake_1.0.json"
        ))
        .unwrap();
        let line = serde_json::from_str(&wake_request(17, &root())).unwrap();
        assert!(jsonschema::is_valid(&schema, &line), "{line}");
    }

    #[test]
    fn no_program_configured_is_skipped() {
        assert_eq!(send_wake(None, 17, &root()), WakeOutcome::Skipped);
        assert_eq!(send_wake(None, 0, &Hash([0; 32])), WakeOutcome::Skipped);
    }

    #[test]
    fn a_program_exiting_zero_is_sent() {
        let program = program_in_mode("ok", "ok");
        assert_eq!(
            run_wake_program(&program, &wake_request(3, &root()), Duration::from_secs(10)),
            WakeOutcome::Sent
        );
        assert_eq!(send_wake(Some(&program), 3, &root()), WakeOutcome::Sent);
    }

    #[test]
    fn a_program_exiting_nonzero_is_failed() {
        let program = program_in_mode("fail", "fail");
        assert_eq!(
            run_wake_program(&program, &wake_request(3, &root()), Duration::from_secs(10)),
            WakeOutcome::Failed("exit 1".into())
        );
    }

    #[test]
    fn a_program_writing_past_the_answer_bound_is_failed() {
        let program = program_in_mode("long", "long");
        assert_eq!(
            run_wake_program(&program, &wake_request(3, &root()), Duration::from_secs(10)),
            WakeOutcome::Failed("answer too long".into())
        );
    }

    #[test]
    fn a_program_sleeping_past_the_timeout_is_failed_bounded() {
        let program = program_in_mode("sleep", "sleep");
        let started = std::time::Instant::now();
        assert_eq!(
            run_wake_program(
                &program,
                &wake_request(3, &root()),
                Duration::from_millis(300)
            ),
            WakeOutcome::Failed("timeout".into())
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the hung program was not cut off at the bound: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_program_that_cannot_be_started_is_failed() {
        let outcome = run_wake_program(
            "/nonexistent/wake-program-that-does-not-exist",
            &wake_request(3, &root()),
            Duration::from_secs(10),
        );
        assert!(
            matches!(&outcome, WakeOutcome::Failed(r) if r.contains("/nonexistent/wake-program-that-does-not-exist")),
            "{outcome:?}"
        );
    }
}
