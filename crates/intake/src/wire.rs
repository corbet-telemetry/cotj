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
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

/// The request name and version.
pub const REQUEST: &str = "corbet.cot.journal.append/1.0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    request: String,
    #[serde(borrow)]
    records: Vec<&'a RawValue>,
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
/// `E-JOURNAL-BATCH`: nothing is appended and the caller keeps the connection open for the next
/// request (see [`crate::limits::MAX_BATCH_RECORDS`]).
pub fn handle_line_with(intake: &mut Intake, line: &[u8], now: Moment, limits: &Limits) -> String {
    let request: Request = match serde_json::from_slice(line) {
        Ok(r) => r,
        Err(e) => return error_line(&format!("not an append request: {e}")),
    };
    if request.request != REQUEST {
        return error_line(&format!("unknown request {:?}", request.request));
    }
    if request.records.len() > limits.max_batch_records {
        return error_line(&format!(
            "E-JOURNAL-BATCH: {} records, the limit is {}",
            request.records.len(),
            limits.max_batch_records
        ));
    }
    let records: Vec<&[u8]> = request.records.iter().map(|r| r.get().as_bytes()).collect();
    match intake.append(&records, now) {
        Ok(answer) => answer_line(&answer),
        Err(e) => error_line(&e.to_string()),
    }
}
