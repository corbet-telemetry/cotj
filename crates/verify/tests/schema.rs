//! The committed schema of the verify result (`verify/<size>.json`) against the bytes this crate
//! writes.

#![allow(clippy::unwrap_used)]

use journal::record::Nanos;
use serde_json::Value;
use verify::{VERIFIER_VERSION, VerifyResult, VerifyResultCheckpoint};

#[test]
fn a_written_result_fits_the_committed_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/journal-verify-result.json")).unwrap();
    for findings in [vec![], vec!["fork\tsize 43".to_string()]] {
        let result = VerifyResult {
            checkpoint: VerifyResultCheckpoint {
                root: "d".repeat(64),
                signature: "— cotj-journal.invalid/2026 AAAA".to_string(),
                size: 43,
            },
            consistent: findings.is_empty(),
            findings,
            verified_at_ns: Nanos(1_800_000_000_123_456_789),
            verifier: VERIFIER_VERSION.to_string(),
        };
        let written: Value = serde_json::from_slice(&result.to_canonical_json().unwrap()).unwrap();
        assert!(jsonschema::is_valid(&schema, &written), "{written}");
    }
}
