//! The signers `cotj serve` can be given: the production seam is a command, the stand-in
//! is a fixture key, and no signer at all is the sealed-vault state.
//!
//! * `command:<program>` — the program is started per checkpoint, receives the note body
//!   on stdin, and writes the 64 signature bytes on stdout. A non-zero exit is a refusal
//!   (a sealed vault answers that way); a timeout bound (see [`crate::limits`]) stops a
//!   hung program. Our code holds no vault token: whatever the program needs to ask the
//!   vault stays inside it.
//! * `fixture:<seed file>` — the existing in-process `Ed25519Signer`, only under
//!   `--allow-fixture-signer`, for tests and the rig.
//! * none — the process serves the intake and signs nothing, saying so once.

use crate::limits::{SIGNER_MAX_ANSWER_BYTES, SIGNER_TIMEOUT};
use journal::note::{Ed25519Signer, NoteSigner, SignRefused};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// A signer built from `--signer`.
pub enum SignerSpec {
    /// Run a program per checkpoint.
    Command {
        /// The program (no arguments; it reads the note body on stdin).
        program: String,
        /// The key name (the log's origin) the program signs for.
        name: String,
        /// The public key the verifier will expect.
        public_key: [u8; 32],
    },
    /// An in-process fixture key.
    Fixture(Ed25519Signer),
}

impl SignerSpec {
    /// The key name.
    pub fn name(&self) -> &str {
        match self {
            SignerSpec::Command { name, .. } => name,
            SignerSpec::Fixture(s) => s.name(),
        }
    }

    /// Sign through the spec; a refusal comes back as [`SignRefused`] and publishes nothing.
    pub fn try_sign(&self, text: &[u8]) -> Result<[u8; 64], SignRefused> {
        match self {
            SignerSpec::Fixture(s) => s.try_sign(text),
            SignerSpec::Command { program, .. } => run_command(program, text, SIGNER_TIMEOUT),
        }
    }
}

impl NoteSigner for SignerSpec {
    fn name(&self) -> &str {
        self.name()
    }

    fn public_key(&self) -> [u8; 32] {
        match self {
            SignerSpec::Command { public_key, .. } => *public_key,
            SignerSpec::Fixture(s) => s.public_key(),
        }
    }

    fn sign(&self, text: &[u8]) -> [u8; 64] {
        // The publishing path uses try_sign; this is only the trait's infallible half, for
        // signers that cannot refuse. A command signer that refuses here has already been
        // asked through try_sign by the caller that publishes.
        self.try_sign(text).unwrap_or([0; 64])
    }

    fn try_sign(&self, text: &[u8]) -> Result<[u8; 64], SignRefused> {
        SignerSpec::try_sign(self, text)
    }
}

/// Run `program` with `text` on stdin under `timeout`; its stdout must be exactly one
/// 64-byte signature and its exit status 0.
///
/// The program is waited on with a bound: a helper thread owns the child, the caller waits
/// on a channel with the timeout, and a timeout kills the child (SIGKILL) and reaps it, so
/// a hung signer neither holds the loop nor leaks a process.
pub fn run_command(program: &str, text: &[u8], timeout: Duration) -> Result<[u8; 64], SignRefused> {
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| SignRefused::Spawn(format!("{program}: {e}")))?;

    // Write the body on a thread so a program that never reads cannot block the caller
    // past the timeout; the pipe is small (a checkpoint text) but the bound must hold
    // regardless.
    let stdin = child.stdin.take();
    let body = text.to_vec();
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
            // Read at most one byte past the bound: a longer answer is a bad answer, not
            // memory to buffer.
            let _ = out
                .by_ref()
                .take((SIGNER_MAX_ANSWER_BYTES + 1) as u64)
                .read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });

    // Wait for the child under the timeout by polling try_wait (the child is ours to reap).
    // Polling at 10 ms keeps a whole interval from being spent here on a healthy signer:
    // a fast signer returns on the first pass after it exits.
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
            Err(e) => return Err(SignRefused::Spawn(format!("{program}: {e}"))),
        }
    };
    let _ = writer.join();
    let answer = rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
    let _ = reader.join();

    let Some(status) = status else {
        return Err(SignRefused::Timeout);
    };
    if !status.success() {
        return Err(SignRefused::Exit(status.code().unwrap_or(-1)));
    }
    let sig: [u8; 64] = answer
        .as_slice()
        .try_into()
        .map_err(|_| SignRefused::BadAnswer)?;
    Ok(sig)
}

/// Build a fixture signer from a seed file under the secret-file rule.
pub fn fixture_from_seed_file(path: &Path, name: &str) -> Result<Ed25519Signer, String> {
    let bytes = crate::secret::read_secret_file(path, crate::limits::FIXTURE_SEED_BYTES)?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{}: a fixture seed is exactly 32 bytes", path.display()))?;
    Ed25519Signer::from_seed(name, seed).map_err(|e| format!("{}: {e}", path.display()))
}
