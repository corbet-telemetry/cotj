//! Reading a secret-bearing file (a fixture seed, a vkey): a regular file, owned by the
//! effective user, closed to everyone else (`mode & 0o077 == 0`), read once, never printed
//! and never put in an error. The check is the one `crate::secret`'s neighbour in the rig
//! (`cotv`'s state directory) makes: euid owner and no group/other bits.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Read `path` (at most `max` bytes) under the secret-file rule.
///
/// On refusal the error names only the path and the rule broken — never a byte of the file.
pub fn read_secret_file(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    // Effective uid, from /proc/self (no libc call needed): the owner field of the status.
    let euid = effective_uid()
        .ok_or_else(|| format!("{}: cannot tell the effective user", path.display()))?;
    let mode = meta.permissions().mode();
    if meta.uid() != euid || mode & 0o077 != 0 {
        return Err(format!(
            "{}: a secret file must be owned by the effective user and closed to others (mode 0600 or tighter)",
            path.display()
        ));
    }
    if meta.len() > max as u64 {
        return Err(format!(
            "{}: secret file is {} bytes, more than the {} allowed",
            path.display(),
            meta.len(),
            max
        ));
    }
    let mut bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > max {
        // The file grew between the check and the read; refuse rather than use a prefix.
        bytes.clear();
        return Err(format!(
            "{}: secret file grew past {} bytes while being read",
            path.display(),
            max
        ));
    }
    Ok(bytes)
}

fn effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Uid: real, effective, saved, fs — the second number is the effective uid.
            return rest.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}
