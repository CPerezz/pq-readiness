//! The expected report of every case in `spec/vectors.json` on the fixture dataset; `sdk/test/vectors.test.ts`
//! checks the SDK against the same file. `UPDATE_VECTORS=1 cargo test --test vectors` rewrites the expectations
//! (review the diff: it is the wording and the levels users see).

use pqready::{compose, dataset::Dataset, model::CheckRequest};
use serde_json::{json, Value};

#[test]
fn vectors() {
    let pk = std::fs::read_to_string("spec/test-signing.pub").unwrap();
    let ds = Dataset::load(std::path::Path::new("spec/fixture/data/current"), Some(pk.trim())).unwrap();
    let path = "spec/vectors.json";
    let mut cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let update = std::env::var("UPDATE_VECTORS").is_ok();
    let mut failed = Vec::new();
    for case in cases.iter_mut() {
        let got = match serde_json::from_value::<CheckRequest>(case["request"].clone()) {
            Err(e) => json!({ "error": format!("bad request body: {e}") }),
            Ok(req) => match compose::check(&ds.snapshot, &ds.manifest.version, &req) {
                Ok(r) => serde_json::to_value(r).unwrap(),
                Err(e) => json!({ "error": e }),
            },
        };
        if update {
            case["expect"] = got;
        } else if case["expect"] != got {
            failed.push(case["name"].as_str().unwrap_or("?").to_string());
        }
    }
    if update {
        std::fs::write(path, serde_json::to_string_pretty(&cases).unwrap() + "\n").unwrap();
    }
    assert!(failed.is_empty(), "cases that differ: {failed:?}");
}
