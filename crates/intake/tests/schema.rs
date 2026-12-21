//! The committed schemas of the append request and response against the real writer: a batch of the
//! record goldens fits the request schema, and every status the writer answers with fits the
//! response schema.

#![allow(clippy::unwrap_used)]

use intake::limits::MAX_BATCH_RECORDS;
use intake::wire::{REQUEST, handle_line};
use intake::{Config, Intake, Moment};
use journal::note::origin;
use journal::record::Ident;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;
use store::FsLog;

fn schema(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// The golden records, each as the bytes a producer sends.
fn goldens() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../journal/tests/goldens");
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect()
}

fn request(records: &[String]) -> String {
    format!(
        "{{\"request\":\"{REQUEST}\",\"records\":[{}]}}",
        records.join(",")
    )
}

#[test]
fn the_request_schema_takes_the_goldens_and_the_record_schema_of_the_log() {
    let record = schema(include_str!(
        "../../../schemas/corbet.cot.journal.record_1.0.json"
    ));
    let append = schema(include_str!(
        "../../../schemas/corbet.cot.journal.append-request_1.0.json"
    ));
    let records = &append["properties"]["records"];
    assert_eq!(records["items"]["oneOf"], record["oneOf"]);
    assert_eq!(records["maxItems"], json!(MAX_BATCH_RECORDS));
    let line: Value = serde_json::from_str(&request(&goldens())).unwrap();
    assert!(jsonschema::is_valid(&append, &line));
}

#[test]
fn every_answer_of_the_writer_fits_the_response_schema() {
    let response = schema(include_str!(
        "../../../schemas/corbet.cot.journal.append-response_1.0.json"
    ));
    let validator = jsonschema::validator_for(&response).unwrap();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("schema-response");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let now = Moment {
        mono: Duration::ZERO,
        wall_ns: 1_766_102_400_000_000_000,
    };
    let config = Config {
        writer_service: Ident::new("corbet.cot.writer@test").unwrap(),
        retry_window: Duration::from_secs(10),
    };
    let log = FsLog::open(&dir, &origin("test")).unwrap();
    let mut intake = Intake::open(log, config, now).unwrap();

    let goldens = goldens();
    let verdict = goldens
        .iter()
        .find(|g| g.contains("\"kind\":\"verdict\"") && g.contains("\"producer\":\"r\""))
        .unwrap();
    // the same producer number with other content
    let other = verdict.replace("\"reason\":\"", "\"reason\":\"other ");
    assert_ne!(*verdict, other);
    let lines = [
        request(&goldens),
        request(std::slice::from_ref(verdict)),
        request(&[other]),
        "{}".to_string(),
    ];
    let mut statuses = BTreeSet::new();
    let mut errors = 0;
    for line in lines {
        let answer: Value =
            serde_json::from_str(&handle_line(&mut intake, line.as_bytes(), now)).unwrap();
        let wrong: Vec<String> = validator
            .iter_errors(&answer)
            .map(|e| e.to_string())
            .collect();
        assert!(wrong.is_empty(), "{answer}: {wrong:?}");
        errors += usize::from(answer.get("error").is_some());
        for result in answer["results"].as_array().into_iter().flatten() {
            statuses.insert(result["status"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(errors, 1);
    let want = ["appended", "conflict", "duplicate", "refused"];
    assert_eq!(statuses, want.map(String::from).into());
}
