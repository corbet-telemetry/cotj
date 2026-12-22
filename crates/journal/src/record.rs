//! Journal records (cut sections 1.1 and 1.2) and their RFC 8785 (JCS) canonical form.
//!
//! Numbers: JCS serialises every number as an IEEE double, so an integer above 2^53 - 1 would
//! silently lose digits (the canonicalizer converts `u64` to `f64`). Nanosecond timestamps are
//! around 1.8e18 and cannot be JSON numbers; they are decimal strings ([`Nanos`]). Every other
//! integer is a [`JsInt`], checked to stay inside the exact range.

use crate::merkle::{Hash, leaf_hash};
use serde::{Deserialize, Serialize};

/// The largest record the writer will accept, in canonical bytes.
///
/// C2SP tlog-tiles stores entries in bundles as "big-endian uint16 length-prefixed log entries",
/// so one entry is at most 65535 bytes. The cut says "64 KiB"; 65536 cannot be encoded in a
/// uint16, so the limit is 65535.
pub const MAX_RECORD_BYTES: usize = 65535;

/// The value of the `schema` field.
pub const SCHEMA: &str = "corbet.cot.journal.record/1.0";

/// Why a record was refused.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// The canonical record is larger than [`MAX_RECORD_BYTES`].
    #[error("E-JOURNAL-SIZE: record is {len} bytes, the limit is {max}")]
    Size {
        /// The canonical length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The record is not valid JSON of the record shape.
    #[error("record is not valid: {0}")]
    Json(#[from] serde_json::Error),
    /// A field combination breaks a rule of the cut.
    #[error("record breaks a rule: {0}")]
    Invalid(&'static str),
    /// The bytes parse as a record but are not its canonical form.
    #[error("record bytes are not in canonical (RFC 8785) form")]
    NotCanonical,
}

fn bad<E: serde::de::Error>(msg: &'static str) -> E {
    E::custom(msg)
}

/// An opaque identifier string (service key, actor id, grant id, state name, store name):
/// 1 to 256 bytes, no whitespace and no control characters. The root's real key type replaces
/// this for `service` later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ident(String);

impl Ident {
    /// Validate and wrap.
    pub fn new(s: impl Into<String>) -> Result<Ident, RecordError> {
        let s = s.into();
        if s.is_empty() || s.len() > 256 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(RecordError::Invalid(
                "identifier: 1..=256 bytes, no whitespace or control characters",
            ));
        }
        Ok(Ident(s))
    }

    /// The string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Ident {
    type Error = serde::de::value::Error;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Ident::new(s).map_err(|_| bad("invalid identifier"))
    }
}

impl From<Ident> for String {
    fn from(i: Ident) -> String {
        i.0
    }
}

/// A declared text (reason, summary): non-empty, no control characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Text(String);

impl Text {
    /// Validate and wrap.
    pub fn new(s: impl Into<String>) -> Result<Text, RecordError> {
        let s = s.into();
        if s.is_empty() || s.chars().any(char::is_control) {
            return Err(RecordError::Invalid(
                "text: non-empty, no control characters",
            ));
        }
        Ok(Text(s))
    }

    /// The string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Text {
    type Error = serde::de::value::Error;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Text::new(s).map_err(|_| bad("invalid text"))
    }
}

impl From<Text> for String {
    fn from(t: Text) -> String {
        t.0
    }
}

/// The largest integer a JCS number carries exactly: 2^53 - 1.
pub const MAX_JS_INT: u64 = (1 << 53) - 1;

/// An integer that survives JCS exactly (at most 2^53 - 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct JsInt(u64);

impl JsInt {
    /// Check the range and wrap.
    pub fn new(v: u64) -> Result<JsInt, RecordError> {
        if v > MAX_JS_INT {
            return Err(RecordError::Invalid(
                "integer above 2^53 - 1 does not survive JCS",
            ));
        }
        Ok(JsInt(v))
    }

    /// The value.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for JsInt {
    type Error = serde::de::value::Error;
    fn try_from(v: u64) -> Result<Self, Self::Error> {
        JsInt::new(v).map_err(|_| bad("integer above 2^53 - 1"))
    }
}

impl From<JsInt> for u64 {
    fn from(v: JsInt) -> u64 {
        v.0
    }
}

/// Nanoseconds since the Unix epoch, serialised as a decimal string (no sign, no leading zeros).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Nanos(pub u64);

impl TryFrom<String> for Nanos {
    type Error = serde::de::value::Error;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let no_zero_lead = s == "0" || !s.starts_with('0');
        if !(digits && no_zero_lead) {
            return Err(bad("nanoseconds: decimal digits, no leading zero"));
        }
        s.parse()
            .map(Nanos)
            .map_err(|_| bad("nanoseconds out of range"))
    }
}

impl From<Nanos> for String {
    fn from(n: Nanos) -> String {
        n.0.to_string()
    }
}

/// A SHA-256 hash as 64 lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hex32(pub Hash);

impl TryFrom<String> for Hex32 {
    type Error = serde::de::value::Error;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Hash::from_hex(&s)
            .map(Hex32)
            .ok_or_else(|| bad("hash: 64 hex digits"))
    }
}

impl From<Hex32> for String {
    fn from(h: Hex32) -> String {
        h.0.to_hex()
    }
}

/// The constant `schema` field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Schema;

impl TryFrom<String> for Schema {
    type Error = serde::de::value::Error;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s == SCHEMA {
            Ok(Schema)
        } else {
            Err(bad("unknown record schema"))
        }
    }
}

impl From<Schema> for String {
    fn from(_: Schema) -> String {
        SCHEMA.to_string()
    }
}

/// Who produced the record (cut 1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Producer {
    /// The rules engine.
    R,
    /// The grant and level component.
    Q,
    /// The collector (also a producer of `level` records).
    L,
    /// Notifications.
    N,
    /// Publication.
    P,
    /// The decision command.
    Decide,
    /// The journal's own records.
    Writer,
    /// The outside judge: the liveness of the judge and of the box (root cut 10 row 6). It writes
    /// `verdict` records beside the rules engine.
    V,
}

/// A reference to evidence kept elsewhere: store, time range, hash; never the evidence itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    /// The store the evidence is in.
    pub store: Ident,
    /// Start of the covered time range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_ns: Option<Nanos>,
    /// End of the covered time range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_ns: Option<Nanos>,
    /// The hash of the evidence.
    pub hash: Hex32,
}

/// The root's `Verdict` words (root cut 3.1), spelled exactly as the root spells them. To be
/// replaced by the root's `words` crate when it lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerdictWord {
    /// All well.
    Healthy,
    /// Working with a fault.
    Degraded,
    /// Not working.
    Failed,
    /// Not known.
    Unknown,
}

/// Kind `verdict` (from r).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// The word left; `null` on a service's first line (always written, never omitted).
    pub from: Option<VerdictWord>,
    /// The word entered.
    pub to: VerdictWord,
    /// The declared static reason text.
    pub reason: Text,
    /// The declaration's generation: SHA-256 of its JCS form (root cut 4.10).
    pub generation: Hex32,
}

/// One target whose applied generation differs from the published one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    /// Where the difference was found.
    pub target: Ident,
    /// The generation actually applied there (the same kind of hash as the published one).
    pub applied_generation: Hex32,
}

/// Kind `rules_in_force` (from p).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesInForce {
    /// The set generation published (SHA-256 of its JCS form).
    pub generation: Hex32,
    /// The target it was applied to (a name).
    pub applied_to: Ident,
    /// When it was applied.
    pub applied_at_ns: Nanos,
    /// The drift report (applied differs from published); empty when none.
    pub drift: Vec<Drift>,
}

/// What happened to an alert: it was raised, or it cleared. Nobody acknowledges or escalates one,
/// and there is deliberately no variant for a silence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AlertEvent {
    /// The alert was raised.
    Raised,
    /// The alert cleared.
    Cleared,
}

/// Kind `alert` (from n).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// The alert id.
    pub alert_id: Ident,
    /// What happened.
    pub event: AlertEvent,
}

/// What a `level` record reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LevelAction {
    /// A level change.
    Change,
    /// A grant.
    Grant,
    /// A refusal.
    Refusal,
    /// An export.
    Export,
}

/// The root's `Level` (root cut 3.1): 0, 1 or 2, a JSON number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct LevelNo(u8);

impl LevelNo {
    /// Check the range 0..=2 and wrap.
    pub fn new(v: u8) -> Result<LevelNo, RecordError> {
        if v > 2 {
            return Err(RecordError::Invalid("level is 0, 1 or 2"));
        }
        Ok(LevelNo(v))
    }

    /// The value.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for LevelNo {
    type Error = serde::de::value::Error;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        LevelNo::new(v).map_err(|_| bad("level is 0, 1 or 2"))
    }
}

impl From<LevelNo> for u8 {
    fn from(l: LevelNo) -> u8 {
        l.0
    }
}

/// The root's `Sensitivity` words (root cut 3.1), spelled exactly as the root spells them. To be
/// replaced by the root's `words` crate when it lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    /// Public.
    Public,
    /// Internal.
    Internal,
    /// Personal data.
    Personal,
    /// Secret.
    Secret,
}

/// Kind `level` (from q, l).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Level {
    /// Change, grant, refusal or export.
    pub action: LevelAction,
    /// The pseudonymous actor id.
    pub actor: Ident,
    /// The level (0, 1 or 2).
    pub level: LevelNo,
    /// The duration in seconds, where one applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_s: Option<JsInt>,
    /// The sensitivity, where one applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<Sensitivity>,
    /// The grant id, where one applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<Ident>,
}

/// Whether a decision opens or closes an incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentEffect {
    /// Opens the incident.
    Opens,
    /// Closes the incident.
    Closes,
}

/// Kind `decision` (from decide).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// The deciding actor.
    pub actor: Ident,
    /// What was decided (declared text).
    pub decided: Text,
    /// The incident id, derived as `<service>#<first_index>`: this record's `service` (the
    /// episode's service key), then `#`, then the decimal leaf index of the episode's first
    /// non-healthy verdict. `episode_sealed`'s id is derived likewise from its own service and
    /// `first_index` (no field exists there). The first index is known when the episode opens,
    /// so `decide` needs no look-ahead. [`Record::validate`] checks only this shape: it is a
    /// pure per-record check (also used by intake before append), so it does not — and must not
    /// — check across records that `first_index` points at an actual non-healthy verdict or
    /// that the episode is open; that would need log state `validate` deliberately does not have.
    pub incident_id: Ident,
    /// Opens or closes it.
    pub effect: IncidentEffect,
}

/// Kind `observed_elsewhere` (from writer). The common `at_ns` is the original observation time;
/// `recorded_at_ns` is when it was recorded late.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedElsewhere {
    /// The source (relay).
    pub source: Ident,
    /// The hash of the observation.
    pub observation_hash: Hex32,
}

/// A range of a producer's sequence that never arrived (both ends inclusive).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    /// The producer whose sequence has the gap.
    pub producer: Producer,
    /// The sequence space: the service the producer numbers per.
    pub service: Ident,
    /// The first missing number (at least 1).
    pub from_seq: JsInt,
    /// The last missing number.
    pub to_seq: JsInt,
}

/// Kind `evidence_lost` (from writer, r).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLost {
    /// The reference that expired or could not be read.
    pub lost: Ref,
    /// Set when the lost thing is a range of a producer's sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<Gap>,
    /// Why (declared text).
    pub why: Text,
    /// When it was found.
    pub found_at_ns: Nanos,
}

/// Kind `episode_sealed` (from r or v).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeSealed {
    /// The first record index of the episode.
    pub first_index: JsInt,
    /// The last record index of the episode.
    pub last_index: JsInt,
    /// The summary, built from declared reasons only.
    pub summary: Text,
    /// The hash of the episode's evidence bundle.
    pub bundle_hash: Hex32,
}

/// Which record a [`Conflict`] is about: a producer's sequence number in one space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqKey {
    /// The producer.
    pub producer: Producer,
    /// The sequence space.
    pub service: Ident,
    /// The sequence number.
    pub producer_seq: JsInt,
}

/// Kind `conflict` (from writer): a second record arrived for a (producer, service, sequence)
/// already in the log, with different content. The conflicting record is not appended; this is.
///
/// The subject is nested under `subject` because the record's own `producer` and `producer_seq`
/// would otherwise appear twice in one JSON object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    /// Which sequence number was contested.
    pub subject: SeqKey,
    /// SHA-256 (lowercase hex) of the canonical bytes of the record in the log.
    pub original_hash: Hex32,
    /// SHA-256 (lowercase hex) of the canonical bytes of the refused record.
    pub conflicting_hash: Hex32,
}

/// The kind and its content (cut 1.2). Serialised flat into the record with a `kind` field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Body {
    /// See [`Verdict`].
    Verdict(Verdict),
    /// See [`RulesInForce`].
    RulesInForce(RulesInForce),
    /// See [`Alert`].
    Alert(Alert),
    /// See [`Level`].
    Level(Level),
    /// See [`Decision`].
    Decision(Decision),
    /// See [`ObservedElsewhere`].
    ObservedElsewhere(ObservedElsewhere),
    /// See [`EvidenceLost`].
    EvidenceLost(EvidenceLost),
    /// See [`EpisodeSealed`].
    EpisodeSealed(EpisodeSealed),
    /// See [`Conflict`].
    Conflict(Conflict),
}

impl Body {
    /// The producers the cut's "From" column allows for this kind.
    pub fn allowed_producers(&self) -> &'static [Producer] {
        match self {
            Body::Verdict(_) => &[Producer::R, Producer::V],
            Body::EpisodeSealed(_) => &[Producer::R, Producer::V],
            Body::RulesInForce(_) => &[Producer::P],
            Body::Alert(_) => &[Producer::N],
            Body::Level(_) => &[Producer::Q, Producer::L],
            Body::Decision(_) => &[Producer::Decide],
            Body::ObservedElsewhere(_) => &[Producer::Writer],
            Body::EvidenceLost(_) => &[Producer::Writer, Producer::R],
            Body::Conflict(_) => &[Producer::Writer],
        }
    }
}

/// One journal record: the common fields of cut 1.1 and the kind of 1.2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Always [`SCHEMA`].
    pub schema: Schema,
    /// Who produced it.
    pub producer: Producer,
    /// The producer's own gapless sequence number.
    pub producer_seq: JsInt,
    /// The root's service key. Required: a record about no service carries the producer's reserved
    /// key `corbet.cot.<producer>@<environment>`.
    pub service: Ident,
    /// When it happened.
    pub at_ns: Nanos,
    /// When the writer appended it.
    pub recorded_at_ns: Nanos,
    /// References to evidence kept elsewhere.
    pub refs: Vec<Ref>,
    /// The kind and its content.
    #[serde(flatten)]
    pub body: Body,
}

fn check_ref(r: &Ref) -> Result<(), RecordError> {
    if let (Some(a), Some(b)) = (r.from_ns, r.to_ns)
        && a > b
    {
        return Err(RecordError::Invalid("ref time range ends before it starts"));
    }
    Ok(())
}

impl Record {
    /// Check the rules a type cannot carry: kind/producer pairing, ranges.
    pub fn validate(&self) -> Result<(), RecordError> {
        if !self.body.allowed_producers().contains(&self.producer) {
            return Err(RecordError::Invalid(
                "this kind may not come from this producer",
            ));
        }
        if self.producer_seq.get() < 1 {
            return Err(RecordError::Invalid("a sequence starts at 1"));
        }
        self.refs.iter().try_for_each(check_ref)?;
        match &self.body {
            Body::EpisodeSealed(e) if e.first_index > e.last_index => {
                Err(RecordError::Invalid("episode ends before it starts"))
            }
            Body::EvidenceLost(e) => {
                check_ref(&e.lost)?;
                match &e.gap {
                    // A gap silences a range of someone else's sequence, so only the writer, which
                    // sees the sequences arrive, may declare one.
                    Some(_) if self.producer != Producer::Writer => Err(RecordError::Invalid(
                        "only the writer may record a sequence gap",
                    )),
                    Some(g) if g.from_seq.get() < 1 => {
                        Err(RecordError::Invalid("a sequence starts at 1"))
                    }
                    Some(g) if g.from_seq > g.to_seq => {
                        Err(RecordError::Invalid("gap ends before it starts"))
                    }
                    _ => Ok(()),
                }
            }
            Body::Conflict(c) if c.subject.producer_seq.get() < 1 => {
                Err(RecordError::Invalid("a sequence starts at 1"))
            }
            Body::Conflict(c) if c.original_hash == c.conflicting_hash => Err(
                RecordError::Invalid("a conflict needs two different records"),
            ),
            Body::Decision(d) => {
                // `<service>#<first_index>`: split at the last `#`. Service keys contain no `#`
                // today (`corbet.cot.<producer>@<environment>`); requiring the head to equal
                // this record's service exactly makes the last-`#` split strict, since a `#`
                // inside the head would fail that equality.
                let valid = d.incident_id.as_str().rsplit_once('#').map(|(head, tail)| {
                    head == self.service.as_str() && {
                        !tail.is_empty()
                            && tail.bytes().all(|b| b.is_ascii_digit())
                            && (tail == "0" || !tail.starts_with('0'))
                            && tail.parse::<u64>().is_ok_and(|v| v <= MAX_JS_INT)
                    }
                });
                if valid == Some(true) {
                    Ok(())
                } else {
                    Err(RecordError::Invalid(
                        "decision incident_id is not <service>#<first_index>",
                    ))
                }
            }
            _ => Ok(()),
        }
    }

    /// The RFC 8785 canonical bytes. Refuses an invalid record and one over [`MAX_RECORD_BYTES`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.validate()?;
        let bytes = serde_json_canonicalizer::to_vec(self)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RecordError::Size {
                len: bytes.len(),
                max: MAX_RECORD_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Parse the canonical bytes of a record. Refuses oversize input, unknown fields, invalid
    /// records and anything that is not byte-for-byte the canonical form.
    pub fn parse(bytes: &[u8]) -> Result<Record, RecordError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RecordError::Size {
                len: bytes.len(),
                max: MAX_RECORD_BYTES,
            });
        }
        let record: Record = serde_json::from_slice(bytes)?;
        if record.canonical_bytes()? != bytes {
            return Err(RecordError::NotCanonical);
        }
        Ok(record)
    }

    /// The tree leaf hash of this record: `SHA-256(0x00 || canonical bytes)`.
    pub fn leaf_hash(&self) -> Result<Hash, RecordError> {
        Ok(leaf_hash(&self.canonical_bytes()?))
    }
}

/// One entry of a stored log: a record, or one of a kind this program does not know (a newer
/// writer's, or a retired one). A reader of a log takes it as it stands; a new record is taken
/// by [`Record::parse`], which refuses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stored {
    /// A record this program knows.
    Record(Record),
    /// One it does not: of it only the common fields are read.
    Unknown {
        /// The word in `kind`, or `alert.` and the word in `event.type`: a word is 1 to 64 of
        /// `a-z`, `0-9` and `_`.
        name: String,
        /// As in [`Record`].
        producer: Producer,
        /// As in [`Record`].
        producer_seq: JsInt,
        /// As in [`Record`].
        service: Ident,
    },
}

/// The name of the kind of `v`, when it is a word this program has no kind for.
fn unknown_name(v: &serde_json::Value) -> Option<String> {
    // the types themselves say which words they have
    fn new_to<T: serde::de::DeserializeOwned>(tag: &str, word: &str) -> bool {
        serde_json::from_value::<T>(serde_json::json!({ tag: word }))
            .is_err_and(|e| e.to_string().starts_with("unknown variant"))
    }
    let word = |v: &serde_json::Value| {
        let plain = |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_');
        let short = v.as_str().filter(|w| (1..=64).contains(&w.len()));
        short.filter(|w| w.bytes().all(plain)).map(str::to_owned)
    };
    let kind = word(&v["kind"])?;
    if kind == "alert" {
        let event = word(&v["event"]["type"])?;
        new_to::<AlertEvent>("type", &event).then(|| format!("alert.{event}"))
    } else {
        new_to::<Body>("kind", &kind).then_some(kind)
    }
}

impl Stored {
    /// Parse one entry of a log. All that [`Record::parse`] refuses stays refused, except a
    /// record of an unknown kind whose size, canonical form and common fields are right.
    pub fn parse(bytes: &[u8]) -> Result<Stored, RecordError> {
        let why = match Record::parse(bytes) {
            Ok(record) => return Ok(Stored::Record(record)),
            Err(why) => why,
        };
        let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return Err(why);
        };
        let Some(name) = unknown_name(&v).filter(|_| bytes.len() <= MAX_RECORD_BYTES) else {
            return Err(why);
        };
        if serde_json_canonicalizer::to_vec(&v)? != bytes {
            return Err(RecordError::NotCanonical);
        }
        let producer = Producer::deserialize(&v["producer"])?;
        // What is left is held to the rules of a record: an alert with a known event in the
        // other's place, any other kind's common fields in a record of the writer's.
        if v["kind"] == "alert" {
            v["event"] = serde_json::json!({"type": "raised"});
        } else {
            v = serde_json::json!({
                "schema": v["schema"], "producer": "writer", "producer_seq": v["producer_seq"],
                "service": v["service"], "at_ns": v["at_ns"],
                "recorded_at_ns": v["recorded_at_ns"], "refs": v["refs"],
                "kind": "observed_elsewhere", "source": "x", "observation_hash": "0".repeat(64),
            });
        }
        let checked = Record::deserialize(&v)?;
        checked.validate()?;
        if serde_json::to_value(&checked)? != v {
            return Err(RecordError::Invalid("a field is not as it is written"));
        }
        Ok(Stored::Unknown {
            name,
            producer,
            producer_seq: checked.producer_seq,
            service: checked.service,
        })
    }

    /// Whose number the entry is: producer, service and sequence number.
    pub fn number(&self) -> (Producer, &str, u64) {
        let (producer, service, seq) = match self {
            Stored::Record(r) => (r.producer, &r.service, r.producer_seq),
            Stored::Unknown {
                producer,
                service,
                producer_seq,
                ..
            } => (*producer, service, *producer_seq),
        };
        (producer, service.as_str(), seq.get())
    }
}
