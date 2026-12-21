//! The committed record schema (`schemas/corbet.cot.journal.record_1.0.json`) against the goldens
//! and against [`Record::parse`]: every golden fits, every kind has one, and on changed goldens the
//! schema and the parser give the same answer, except for the rules a schema does not say.

#![allow(clippy::unwrap_used)]

use journal::record::Record;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

const RECORD: &str = include_str!("../../../schemas/corbet.cot.journal.record_1.0.json");

fn schema() -> Value {
    serde_json::from_str(RECORD).unwrap()
}

fn goldens() -> Vec<(String, Value)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/goldens");
    let mut all: Vec<(String, Value)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            (
                name,
                serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap(),
            )
        })
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

fn parses(doc: &Value) -> bool {
    Record::parse(&serde_json_canonicalizer::to_vec(doc).unwrap()).is_ok()
}

#[test]
fn every_golden_fits_and_every_kind_of_the_schema_has_one() {
    let schema = schema();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let goldens = goldens();
    for (name, doc) in &goldens {
        let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{name}: {errors:?}");
    }
    let declared: BTreeSet<&str> = schema["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["properties"]["kind"]["const"].as_str().unwrap())
        .collect();
    let covered: BTreeSet<&str> = goldens
        .iter()
        .map(|g| g.1["kind"].as_str().unwrap())
        .collect();
    assert_eq!(declared, covered);
}

/// Every object in `v`, as a JSON pointer (the record itself is `""`).
fn objects(v: &Value, at: String, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            out.push(at.clone());
            m.iter()
                .for_each(|(k, v)| objects(v, format!("{at}/{k}"), out));
        }
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, v)| objects(v, format!("{at}/{i}"), out)),
        _ => {}
    }
}

/// One object of the record changed: a field removed, a field of another type or word, an unknown
/// field added. With the changed field and the name of the change.
fn changes(doc: &Value) -> Vec<(String, String, Value)> {
    let mut pointers = Vec::new();
    objects(doc, String::new(), &mut pointers);
    let words = [
        json!(null),
        json!(true),
        json!(0),
        json!(-1),
        json!(3),
        json!(1.5),
        json!(9_007_199_254_740_992_u64),
        json!(""),
        json!("x y"),
        json!("01"),
        json!([]),
        json!({}),
        // every producer, so that the schema's and the code's kind/producer pairs are compared
        json!("r"),
        json!("q"),
        json!("l"),
        json!("n"),
        json!("p"),
        json!("decide"),
        json!("writer"),
        json!("v"),
    ];
    let mut out = Vec::new();
    for at in pointers {
        let fields: Map<String, Value> = doc.pointer(&at).unwrap().as_object().unwrap().clone();
        let mut push = |field: String, what: String, change: &dyn Fn(&mut Map<String, Value>)| {
            let mut d = doc.clone();
            change(d.pointer_mut(&at).unwrap().as_object_mut().unwrap());
            out.push((field, what, d));
        };
        let added = format!("{at}/unknown");
        push(added.clone(), format!("add {added}"), &|m| {
            m.insert("unknown".into(), json!(1));
        });
        for key in fields.keys() {
            let field = format!("{at}/{key}");
            push(field.clone(), format!("drop {field}"), &|m| {
                m.remove(key);
            });
            for w in &words {
                push(field.clone(), format!("set {field} {w}"), &|m| {
                    m.insert(key.clone(), w.clone());
                });
            }
        }
    }
    out
}

/// The fields a rule across two fields reads (the incident of a decision, the order of a range,
/// who may declare a gap): the schema takes any value of the right type there.
const ACROSS_FIELDS: &[(&str, &str)] = &[
    ("decision", "/service"),
    ("decision", "/incident_id"),
    ("episode_sealed", "/first_index"),
    ("episode_sealed", "/last_index"),
    ("evidence_lost_gap", "/producer"),
    ("evidence_lost_gap", "/gap/from_seq"),
    ("evidence_lost_gap", "/gap/to_seq"),
];

/// Declared texts: the schema says "a string", the parser also refuses an empty one.
const TEXTS: &[&str] = &["/reason", "/decided", "/why", "/summary"];

#[test]
fn schema_and_parser_agree_on_changed_goldens() {
    let validator = jsonschema::validator_for(&schema()).unwrap();
    let mut differ = Vec::new();
    let mut compared = 0;
    for (name, golden) in goldens() {
        for (field, change, doc) in changes(&golden) {
            compared += 1;
            let (fits, parsed) = (validator.is_valid(&doc), parses(&doc));
            // What the writer takes, the schema must never refuse.
            assert!(
                fits || !parsed,
                "{name}: {change}: parsed but refused by the schema"
            );
            let parser_only = ACROSS_FIELDS.contains(&(name.as_str(), field.as_str()))
                || (TEXTS.contains(&field.as_str()) && doc.pointer(&field) == Some(&json!("")));
            if fits && !parsed && !parser_only {
                differ.push(format!("{name}: {change}"));
            }
        }
    }
    assert!(compared > 1000, "only {compared} changes");
    assert!(
        differ.is_empty(),
        "the schema accepts what the parser refuses: {differ:#?}"
    );
}
