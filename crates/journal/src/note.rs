//! C2SP tlog-checkpoint text and C2SP signed notes (Ed25519, signature type 0x01).
//!
//! A checkpoint note is `origin \n size \n base64(root) \n`, then an empty line, then signature
//! lines `— <key name> <base64(key id || signature)>`. The key name is the log's origin, and the
//! key id is `SHA-256(name || 0x0A || 0x01 || public key)[..4]`.

use crate::merkle::Hash;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};

/// The log's name in the origin line. A placeholder: the owner chooses the real name from cdsn
/// (cut open point 2), and this is the only place it is written.
pub const ORIGIN_NAME: &str = "cotj-journal.invalid";

/// The origin line of the log of one period: `<name>/<period>`; each period is its own log.
pub fn origin(period: &str) -> String {
    format!("{ORIGIN_NAME}/{period}")
}

/// The Ed25519 signature type byte of a signed note.
const SIG_ED25519: u8 = 0x01;

/// Why a note or checkpoint was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoteError {
    /// The text is not a checkpoint: needs origin, decimal size and a 32-byte base64 root.
    #[error("not a checkpoint: {0}")]
    Checkpoint(&'static str),
    /// The bytes are not a well-formed signed note.
    #[error("not a signed note: {0}")]
    Format(&'static str),
    /// A verifier key string is not `name+hexid+base64(type||key)`.
    #[error("not a verifier key: {0}")]
    Vkey(&'static str),
    /// No signature from a known key verified.
    #[error("no valid signature from a known key")]
    NoValidSignature,
    /// A signature from a known key failed to verify.
    #[error("signature of a known key does not verify")]
    BadSignature,
}

/// What a checkpoint says: which log, how big, and the root at that size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The log's origin line.
    pub origin: String,
    /// The number of leaves.
    pub size: u64,
    /// The RFC 6962 root at that size.
    pub root: Hash,
}

impl Checkpoint {
    /// The note text: three lines, each ending in a newline.
    pub fn text(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            B64.encode(self.root.0)
        )
    }

    /// Parse the note text. Extension lines are refused: the journal writes none, so this parser is
    /// for the journal's own checkpoints only. tlog-checkpoint allows extension lines, so a witness
    /// or co-signer path for foreign checkpoints must not reuse it.
    pub fn parse(text: &str) -> Result<Checkpoint, NoteError> {
        let body = text
            .strip_suffix('\n')
            .ok_or(NoteError::Checkpoint("no final newline"))?;
        let lines: Vec<&str> = body.split('\n').collect();
        let [origin, size, root] = lines[..] else {
            return Err(NoteError::Checkpoint("expected exactly three lines"));
        };
        if origin.is_empty() {
            return Err(NoteError::Checkpoint("empty origin"));
        }
        let canonical_size =
            size == "0" || (!size.starts_with('0') && size.bytes().all(|b| b.is_ascii_digit()));
        if size.is_empty() || !canonical_size {
            return Err(NoteError::Checkpoint("size is not a plain decimal"));
        }
        let size = size
            .parse()
            .map_err(|_| NoteError::Checkpoint("size out of range"))?;
        let raw = B64
            .decode(root)
            .map_err(|_| NoteError::Checkpoint("root is not canonical base64"))?;
        let root: [u8; 32] = raw
            .try_into()
            .map_err(|_| NoteError::Checkpoint("root is not 32 bytes"))?;
        Ok(Checkpoint {
            origin: origin.to_string(),
            size,
            root: Hash(root),
        })
    }
}

fn key_id(name: &str, public: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([0x0a, SIG_ED25519]);
    h.update(public);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

fn name_ok(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c == '+')
}

/// A note signer. The production signer will call OpenBao; tests use [`Ed25519Signer`].
pub trait NoteSigner {
    /// The key name (the log's origin).
    fn name(&self) -> &str;
    /// The 32-byte Ed25519 public key.
    fn public_key(&self) -> [u8; 32];
    /// Sign the note text.
    fn sign(&self, text: &[u8]) -> [u8; 64];
    /// Sign the note text, refusing when the key is unavailable (a sealed vault, a program
    /// that exits non-zero, a timeout). The default keeps the infallible [`NoteSigner::sign`]
    /// for signers that cannot refuse. A fallible signer overrides this and leaves `sign`
    /// unreachable from the publishing path: [`sign_checkpoint`] uses this method, so a
    /// refusal publishes nothing.
    fn try_sign(&self, text: &[u8]) -> Result<[u8; 64], SignRefused> {
        Ok(self.sign(text))
    }
}

/// The key was asked and refused (or could not be asked): no signature exists, and the
/// caller must publish no checkpoint. Carries no secret: only what kind of refusal it was.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignRefused {
    /// The signer program ran and exited non-zero (a sealed vault answers this way).
    #[error("signer refused (exit {0})")]
    Exit(i32),
    /// The signer program did not finish inside its bound and was killed.
    #[error("signer timed out")]
    Timeout,
    /// The signer program could not be started, or its answer could not be read.
    #[error("signer could not be run: {0}")]
    Spawn(String),
    /// The signer program answered with something that is not a 64-byte signature.
    #[error("signer answer is not a 64-byte signature")]
    BadAnswer,
}

/// An in-process Ed25519 signer, for fixture keys.
pub struct Ed25519Signer {
    name: String,
    key: SigningKey,
}

impl Ed25519Signer {
    /// A signer from a 32-byte seed. Production never calls this: its key stays in OpenBao.
    pub fn from_seed(name: impl Into<String>, seed: [u8; 32]) -> Result<Ed25519Signer, NoteError> {
        let name = name.into();
        if !name_ok(&name) {
            return Err(NoteError::Vkey("key name has spaces or a plus"));
        }
        Ok(Ed25519Signer {
            name,
            key: SigningKey::from_bytes(&seed),
        })
    }

    /// The verifier key string `name+hex(key id)+base64(0x01 || public key)`.
    pub fn vkey(&self) -> String {
        let public = self.public_key();
        let id = key_id(&self.name, &public);
        let mut material = vec![SIG_ED25519];
        material.extend_from_slice(&public);
        format!(
            "{}+{:02x}{:02x}{:02x}{:02x}+{}",
            self.name,
            id[0],
            id[1],
            id[2],
            id[3],
            B64.encode(material)
        )
    }
}

impl NoteSigner for Ed25519Signer {
    fn name(&self) -> &str {
        &self.name
    }
    fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
    fn sign(&self, text: &[u8]) -> [u8; 64] {
        self.key.sign(text).to_bytes()
    }
}

/// Sign a checkpoint: the note text, an empty line and one signature line. A signer that
/// refuses ([`NoteSigner::try_sign`]) publishes nothing: no note is returned.
pub fn sign_checkpoint(cp: &Checkpoint, signer: &dyn NoteSigner) -> Result<String, SignRefused> {
    let text = cp.text();
    let sig = signer.try_sign(text.as_bytes())?;
    let mut blob = key_id(signer.name(), &signer.public_key()).to_vec();
    blob.extend_from_slice(&sig);
    Ok(format!(
        "{text}\n\u{2014} {} {}\n",
        signer.name(),
        B64.encode(blob)
    ))
}

/// A verifier key: one trusted log key.
#[derive(Clone, Debug)]
pub struct Verifier {
    name: String,
    id: [u8; 4],
    key: VerifyingKey,
}

impl Verifier {
    /// Parse `name+hex(key id)+base64(0x01 || public key)`.
    pub fn from_vkey(vkey: &str) -> Result<Verifier, NoteError> {
        let parts: Vec<&str> = vkey.splitn(3, '+').collect();
        let [name, id_hex, material] = parts[..] else {
            return Err(NoteError::Vkey("expected name+id+key"));
        };
        if !name_ok(name) {
            return Err(NoteError::Vkey("bad key name"));
        }
        let id_bytes = Hash::from_hex(&format!("{id_hex:0<64}"))
            .filter(|_| id_hex.len() == 8)
            .ok_or(NoteError::Vkey("key id is not 8 lowercase hex digits"))?;
        let id: [u8; 4] = [id_bytes.0[0], id_bytes.0[1], id_bytes.0[2], id_bytes.0[3]];
        let raw = B64
            .decode(material)
            .map_err(|_| NoteError::Vkey("key is not base64"))?;
        let [SIG_ED25519, public @ ..] = raw.as_slice() else {
            return Err(NoteError::Vkey("not an Ed25519 key (type 0x01)"));
        };
        let public: [u8; 32] = public
            .try_into()
            .map_err(|_| NoteError::Vkey("key is not 32 bytes"))?;
        if key_id(name, &public) != id {
            return Err(NoteError::Vkey("key id does not match name and key"));
        }
        let key =
            VerifyingKey::from_bytes(&public).map_err(|_| NoteError::Vkey("not a curve point"))?;
        Ok(Verifier {
            name: name.to_string(),
            id,
            key,
        })
    }

    /// The key name (the log's origin).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The 32-byte Ed25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// Verify a signed note and return the checkpoint it carries.
    ///
    /// Signatures from unknown keys are ignored; a signature from this key that fails rejects the
    /// note; at least one signature of this key must verify.
    pub fn open(&self, note: &[u8]) -> Result<Checkpoint, NoteError> {
        self.open_with_signature(note).map(|(cp, _)| cp)
    }

    /// Verify a signed note and return both the checkpoint it carries and the exact verified
    /// signature line for this key (`"— <name> <base64>"`, with no trailing newline).
    ///
    /// Uses the same verification rules as [`Verifier::open`] and [`Verifier::open_text`].
    pub fn open_with_signature(&self, note: &[u8]) -> Result<(Checkpoint, String), NoteError> {
        let (text, sig_line) = self.open_text_with_signature(note)?;
        Ok((Checkpoint::parse(&text)?, sig_line))
    }

    /// Verify a signed note and return its text (the signed part, with the final newline).
    pub fn open_text(&self, note: &[u8]) -> Result<String, NoteError> {
        self.open_text_with_signature(note).map(|(text, _)| text)
    }

    fn open_text_with_signature(&self, note: &[u8]) -> Result<(String, String), NoteError> {
        let note = std::str::from_utf8(note).map_err(|_| NoteError::Format("not UTF-8"))?;
        if note.chars().any(|c| c < ' ' && c != '\n') {
            return Err(NoteError::Format("control character"));
        }
        let split = note
            .rfind("\n\n")
            .ok_or(NoteError::Format("no blank line before signatures"))?;
        let (text, sigs) = (&note[..=split], &note[split + 2..]);
        let sigs = sigs
            .strip_suffix('\n')
            .ok_or(NoteError::Format("signature line has no newline"))?;
        let mut verified_line: Option<&str> = None;
        for line in sigs.split('\n') {
            let rest = line.strip_prefix("\u{2014} ").ok_or(NoteError::Format(
                "signature line does not start with an em dash",
            ))?;
            let (name, b64) = rest
                .split_once(' ')
                .ok_or(NoteError::Format("signature line has no signature"))?;
            let blob = B64
                .decode(b64)
                .map_err(|_| NoteError::Format("signature is not canonical base64"))?;
            if blob.len() < 4 {
                return Err(NoteError::Format("signature shorter than a key id"));
            }
            if name != self.name || blob[..4] != self.id {
                continue;
            }
            let sig: [u8; 64] = blob[4..].try_into().map_err(|_| NoteError::BadSignature)?;
            self.key
                .verify(text.as_bytes(), &Signature::from_bytes(&sig))
                .map_err(|_| NoteError::BadSignature)?;
            if verified_line.is_none() {
                verified_line = Some(line);
            }
        }
        let Some(sig_line) = verified_line else {
            return Err(NoteError::NoValidSignature);
        };
        Ok((text.to_string(), sig_line.to_string()))
    }
}
