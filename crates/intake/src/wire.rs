//! The wire format of `corbet.cot.journal.append/1.0`: one JSON object per line, in both
//! directions (a canonical record never holds a raw newline, so a line is a whole request).
//!
//! Request:
//!
//! ```text
//! {"request":"corbet.cot.journal.append/1.0","records":[<record>,<record>,...]}
//! ```
//!
//! Each `<record>` is a journal record in its canonical (RFC 8785) form, byte for byte: the
//! writer checks the bytes it is given, it does not re-canonicalise them.
//!
//! Response, one `results` element per record in request order:
//!
//! ```text
//! {"request":"corbet.cot.journal.append/1.0","tree_size":N,"results":[
//!   {"status":"appended","index":I},
//!   {"status":"duplicate","index":I},
//!   {"status":"conflict","original_index":I,"conflict_index":J},
//!   {"status":"refused","reason":"bad_record","detail":"..."}]}
//! ```
//!
//! `appended`, `duplicate` and `conflict` hold only when the head of `tree_size` is durable;
//! `appended` and `duplicate` are the acknowledgement (the leaf index and the local tree size that
//! includes it). `conflict` and `refused` are not: the producer's record is not in the log. If the
//! writer could not make the batch durable the response is `{"request":...,"error":"..."}` and
//! nothing in the batch is acknowledged.

use crate::limits::Limits;
use crate::{Answer, Intake, Moment, Outcome};
use journal::record::Producer;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;

/// The request name and version.
pub const REQUEST: &str = "corbet.cot.journal.append/1.0";

/// Marker returned by [`parse_request`] when the batch bound fired during the parse, kept
/// distinct from a merely malformed line. The server maps this to the `E-JOURNAL-BATCH` line
/// and keeps the connection open.
#[derive(Debug)]
pub(crate) enum ParseError {
    BatchTooLarge,
    Json(serde_json::Error),
}

impl ParseError {
    /// The stable `E-JOURNAL-BATCH` error line for this refusal.
    pub(crate) fn batch_error_line(&self, limits: &Limits) -> String {
        error_line(&format!(
            "E-JOURNAL-BATCH: over the limit of {} records",
            limits.max_batch_records
        ))
    }

    /// The error line for a batch over the bound under `limits`.
    pub(crate) fn to_error_line(&self, limits: &Limits) -> String {
        match self {
            ParseError::BatchTooLarge => self.batch_error_line(limits),
            ParseError::Json(e) => error_line(&format!("not an append request: {e}")),
        }
    }
}

/// The `records` sequence, counted *while* parsing: the visitor errors as soon as the
/// (limit + 1)-th element is seen, so an over-long batch never materialises its elements (no
/// `Vec` of all of them) and the error aborts the parse at that point rather than after the
/// whole line has been read. Memory stays bounded by the bound, not by the sender's element
/// count.
struct BoundedRecords<'f> {
    max: usize,
    /// Set by the visitor, and only by it, when it errors at the (max + 1)-th element: the
    /// exact signal that the batch bound fired (the error text is not trusted for this).
    over: &'f Cell<bool>,
}

impl<'de> Visitor<'de> for BoundedRecords<'_> {
    type Value = Vec<&'de RawValue>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a sequence of records within the batch bound")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out: Vec<&'de RawValue> = Vec::new();
        while let Some(record) = seq.next_element()? {
            if out.len() >= self.max {
                self.over.set(true);
                return Err(de::Error::custom("E-JOURNAL-BATCH"));
            }
            out.push(record);
        }
        Ok(out)
    }
}

impl<'de> DeserializeSeed<'de> for BoundedRecords<'_> {
    type Value = Vec<&'de RawValue>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

/// One parsed append request.
pub(crate) struct ParsedRequest<'a> {
    request: String,
    records: Vec<&'a RawValue>,
}

impl ParsedRequest<'_> {
    /// The request name as parsed.
    pub(crate) fn request_name(&self) -> &str {
        &self.request
    }

    /// Append this already-parsed batch to `intake` and give the response line. The caller
    /// holds the intake lock for exactly this; parsing (and with it the batch-bound check)
    /// happened before the lock was taken.
    pub(crate) fn append_to(self, intake: &mut Intake, now: Moment) -> String {
        self.append_to_for(intake, None, now)
    }

    /// Append this already-parsed batch on behalf of a peer allowed to send only
    /// as `allowed`'s producers, and give the response line.
    pub(crate) fn append_to_for(
        self,
        intake: &mut Intake,
        allowed: Option<&BTreeSet<Producer>>,
        now: Moment,
    ) -> String {
        let records: Vec<&[u8]> = self.records.iter().map(|r| r.get().as_bytes()).collect();
        match intake.append_batch_for(&records, allowed, now) {
            Ok(answer) => answer_line(&answer),
            Err(e) => error_line(&e.to_string()),
        }
    }
}

/// A seed that parses the request object, threading the batch bound to the `records` field.
/// Field handling (unknown fields refused, missing and duplicate fields refused) matches what
/// the old `#[derive(Deserialize)] #[serde(deny_unknown_fields)]` did; the derive cannot count
/// the `records` sequence while parsing, which is why this is hand-written.
struct RequestSeed<'f> {
    max_batch_records: usize,
    over: &'f Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for RequestSeed<'_> {
    type Value = ParsedRequest<'de>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct RequestVisitor<'f> {
            max_batch_records: usize,
            over: &'f Cell<bool>,
        }

        impl<'de> Visitor<'de> for RequestVisitor<'_> {
            type Value = ParsedRequest<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an append request object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut request: Option<String> = None;
                let mut records: Option<Vec<&'de RawValue>> = None;
                // A `Cow`, not a `&str`: a key written with a JSON escape (`"\u0072equest"`)
                // cannot be borrowed from the line and must still be accepted.
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    match &*key {
                        "request" => {
                            if request.is_some() {
                                return Err(de::Error::duplicate_field("request"));
                            }
                            request = Some(map.next_value()?);
                        }
                        "records" => {
                            if records.is_some() {
                                return Err(de::Error::duplicate_field("records"));
                            }
                            records = Some(map.next_value_seed(BoundedRecords {
                                max: self.max_batch_records,
                                over: self.over,
                            })?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["request", "records"]));
                        }
                    }
                }
                let request = request.ok_or_else(|| de::Error::missing_field("request"))?;
                let records = records.ok_or_else(|| de::Error::missing_field("records"))?;
                Ok(ParsedRequest { request, records })
            }
        }

        deserializer.deserialize_map(RequestVisitor {
            max_batch_records: self.max_batch_records,
            over: self.over,
        })
    }
}

/// Parse one request line under `limits`, enforcing the batch bound *during* the parse (see
/// [`BoundedRecords`]). Public within the crate so the server can parse *before* taking the
/// intake lock: an over-long batch is then refused with `E-JOURNAL-BATCH` without ever holding
/// the lock, and the lock is held only to append an accepted batch.
pub(crate) fn parse_request<'a>(
    line: &'a [u8],
    limits: &Limits,
) -> Result<ParsedRequest<'a>, ParseError> {
    let over = Cell::new(false);
    let seed = RequestSeed {
        max_batch_records: limits.max_batch_records,
        over: &over,
    };
    let mut de = serde_json::Deserializer::from_slice(line);
    // The value, then the end of the input: trailing bytes (`{..} x`, `{..}{..}`) are as
    // malformed as they always were. Only trailing whitespace is fine.
    let parsed = seed.deserialize(&mut de).and_then(|r| de.end().map(|()| r));
    match parsed {
        Ok(request) => Ok(request),
        // `serde_json` erases the visitor's error type into its own, so the visitor says
        // through `over` that it was the one that refused; an error whose text merely
        // contains the word (an unknown field of that name) is an ordinary one.
        Err(_) if over.get() => Err(ParseError::BatchTooLarge),
        Err(e) => Err(ParseError::Json(e)),
    }
}

fn outcome_json(o: &Outcome) -> Value {
    match o {
        Outcome::Appended { index } => json!({"status": "appended", "index": index}),
        Outcome::Duplicate { index } => json!({"status": "duplicate", "index": index}),
        Outcome::Conflict {
            original_index,
            conflict_index,
        } => json!({
            "status": "conflict",
            "original_index": original_index,
            "conflict_index": conflict_index,
        }),
        Outcome::Refused { reason, detail } => {
            json!({"status": "refused", "reason": reason, "detail": detail})
        }
    }
}

/// The response line (without the newline) for an answer.
pub fn answer_line(answer: &Answer) -> String {
    json!({
        "request": REQUEST,
        "tree_size": answer.tree_size,
        "results": answer.outcomes.iter().map(outcome_json).collect::<Vec<_>>(),
    })
    .to_string()
}

/// The response line (without the newline) for a request that was not served.
pub fn error_line(message: &str) -> String {
    json!({"request": REQUEST, "error": message}).to_string()
}

/// Serve one request line: parse it, append the batch, and give the response line.
pub fn handle_line(intake: &mut Intake, line: &[u8], now: Moment) -> String {
    handle_line_with(intake, line, now, &Limits::default())
}

/// Serve one request line under `limits`. An over-long batch is refused with the stable word
/// `E-JOURNAL-BATCH`: nothing is appended and the caller (the server) keeps the connection open
/// for the next request (see [`crate::limits::MAX_BATCH_RECORDS`]). The bound is enforced while
/// parsing, so by the time this returns `E-JOURNAL-BATCH` no element past the bound was ever
/// materialised. The server parses before taking the intake lock (see [`parse_request`]); this
/// convenience entry point parses and appends under the caller's lock.
pub fn handle_line_with(intake: &mut Intake, line: &[u8], now: Moment, limits: &Limits) -> String {
    let request = match parse_request(line, limits) {
        Ok(r) => r,
        Err(e) => return e.to_error_line(limits),
    };
    if request.request != REQUEST {
        return error_line(&format!("unknown request {:?}", request.request));
    }
    request.append_to(intake, now)
}
