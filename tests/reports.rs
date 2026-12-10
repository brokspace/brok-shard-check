//! The JSON report, SARIF and the SBOM.

mod support;

use std::path::{Path, PathBuf};

use brok_shard_check::model::{Provenance, Status, Verdict};
use brok_shard_check::{Options, PROFILE_PUBLIC_REGISTRY, analyze, report_json, sarif, sbom};
use serde_json::{Value, json};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn schema() -> Value {
    serde_json::from_str(report_json::SCHEMA).unwrap()
}

fn bad_package() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("shard.json"),
        r#"{"name":"Bad","version":"1","entrypoint":"../x","build":{"command":["sh","-c","x"],"artifact":"a"}}"#,
    )
    .unwrap();
    std::fs::write(tmp.path().join("notes.txt"), "x").unwrap();
    tmp
}

fn provenance() -> Provenance {
    Provenance {
        artifact_digest: Some(format!("sha256:{}", "b".repeat(64))),
        repository: Some("acme/todo-scanner".into()),
        commit: Some("a".repeat(40)),
        tag: Some("v1.2.0".into()),
    }
}

fn options(profile: &str, provenance: Provenance) -> Options {
    Options { profile: profile.to_owned(), provenance, ..Options::default() }
}

#[test]
fn json_reports_follow_the_published_schema() {
    let schema = schema();
    assert_eq!(schema["properties"]["schemaVersion"]["pattern"], "^1\\.[0-9]+$");
    let bad = bad_package();
    let missing = tempfile::tempdir().unwrap();
    for (dir, profile, expected) in [
        (fixture("valid-process"), PROFILE_PUBLIC_REGISTRY, Verdict::Passed),
        (fixture("valid-skills"), "default", Verdict::Passed),
        (bad.path().to_path_buf(), "default", Verdict::Failed),
        (missing.path().to_path_buf(), PROFILE_PUBLIC_REGISTRY, Verdict::Failed),
    ] {
        let report = analyze(&dir, &options(profile, provenance())).unwrap().report;
        assert_eq!(report.verdict, expected);
        let value: Value = serde_json::from_str(&report_json::render(&report)).unwrap();
        let errors = support::validate(&schema, &value);
        assert!(errors.is_empty(), "{errors:#?}\n{value:#}");
        assert_eq!(value["schemaVersion"], "1.0");
        assert_eq!(value["provenance"]["tag"], "v1.2.0");
        assert!(value["limitations"][0].as_str().unwrap().contains("does not mean the shard is safe"));
    }
}

#[test]
fn the_validator_rejects_what_the_schema_forbids() {
    let schema = schema();
    let report = analyze(&fixture("valid-skills"), &Options::default()).unwrap().report;
    let good: Value = serde_json::from_str(&report_json::render(&report)).unwrap();
    for (name, change) in [
        ("an unknown field", json!({ "extra": 1 })),
        ("a wrong verdict", json!({ "verdict": "ok" })),
        ("no limitations", json!({ "limitations": [] })),
        ("a bad schema version", json!({ "schemaVersion": "2.0" })),
        ("a bad digest", json!({ "subject": { "treeDigest": "sha256:00" } })),
    ] {
        let mut value = good.clone();
        for (key, new) in change.as_object().unwrap() {
            value[key] = new.clone();
        }
        assert!(!support::validate(&schema, &value).is_empty(), "{name} was accepted");
    }
}

#[test]
fn a_report_stays_within_what_the_hub_accepts() {
    // 500 findings at most, messages up to 1000 characters, locations up to 300, rule ids up to 100.
    let tmp = tempfile::tempdir().unwrap();
    // Many problems of one rule: skills directories that do not exist, with long names.
    let long = "x".repeat(200);
    let dirs: Vec<String> = (0..80).map(|i| format!("\"{long}-{i}\"")).collect();
    std::fs::write(
        tmp.path().join("shard.json"),
        format!(r#"{{"name":"a-b","version":"1.0.0","skills":[{}]}}"#, dirs.join(",")),
    )
    .unwrap();
    let report = analyze(tmp.path(), &Options::default()).unwrap().report;
    assert!(report.findings.len() <= 500, "{}", report.findings.len());
    assert!(report.findings.iter().all(|f| f.message.chars().count() <= 1000));
    assert_eq!(report.verdict, Verdict::Failed);
    let last = report.findings.iter().rfind(|f| f.rule_id == "skills.directory").unwrap();
    assert!(last.message.contains("more problems of this kind are not listed"), "{}", last.message);
    let value: Value = serde_json::from_str(&report_json::render(&report)).unwrap();
    assert!(support::validate(&schema(), &value).is_empty());
}

#[test]
fn the_json_report_is_byte_for_byte_reproducible() {
    let run =
        || report_json::render(&analyze(&fixture("valid-process"), &options("default", provenance())).unwrap().report);
    assert_eq!(run(), run());
}

#[test]
fn bad_provenance_is_refused() {
    for bad in [
        Provenance { artifact_digest: Some("sha256:abc".into()), ..Provenance::default() },
        Provenance { repository: Some("not a repo".into()), ..Provenance::default() },
        Provenance { commit: Some("abc123".into()), ..Provenance::default() },
        Provenance { tag: Some(String::new()), ..Provenance::default() },
    ] {
        assert!(analyze(&fixture("valid-skills"), &options("default", bad)).is_err());
    }
}

#[test]
fn sarif_has_what_code_scanning_needs() {
    let bad = bad_package();
    let report = analyze(bad.path(), &Options::default()).unwrap().report;
    let log = sarif::to_value(&report);
    assert_eq!(log["version"], "2.1.0");
    assert!(log["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "brok-shard-check");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), report.with_status(Status::Failed).count());
    assert!(!results.is_empty());
    for result in results {
        // Every result names a rule of the driver, has a message, a level and a location with a start line.
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[index]["id"], result["ruleId"]);
        assert!(result["message"]["text"].as_str().is_some_and(|t| !t.is_empty()));
        assert!(["error", "warning", "note"].contains(&result["level"].as_str().unwrap()));
        let physical = &result["locations"][0]["physicalLocation"];
        assert!(physical["artifactLocation"]["uri"].as_str().is_some());
        assert!(physical["region"]["startLine"].as_u64().unwrap() >= 1);
    }
    for rule in rules {
        assert!(rule["properties"]["security-severity"].as_str().unwrap().parse::<f64>().is_ok());
    }
    // No absolute path leaks into the log.
    assert!(!log.to_string().contains(&bad.path().display().to_string()));
    // A package with nothing wrong has no results.
    let ok = analyze(&fixture("valid-skills"), &Options::default()).unwrap().report;
    assert!(sarif::to_value(&ok)["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn rules_that_did_not_finish_are_notifications_not_silence() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("shard.json"), "{ nope").unwrap();
    let report = analyze(tmp.path(), &Options::default()).unwrap().report;
    let log = sarif::to_value(&report);
    let notifications = log["runs"][0]["invocations"][0]["toolExecutionNotifications"].as_array().unwrap();
    assert!(notifications.iter().any(|n| n["message"]["text"].as_str().unwrap().starts_with("not_run")));
    assert_eq!(log["runs"][0]["properties"]["verdict"], "failed");
}

#[test]
fn the_sbom_is_cyclonedx_and_says_what_it_leaves_out() {
    let analysis = analyze(&fixture("valid-process"), &options("default", provenance())).unwrap();
    let manifest = analysis.manifest.unwrap();
    let bom = sbom::to_value(&manifest, analysis.report.subject.tree_digest.as_deref(), &provenance(), "0.1.0");
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    let component = &bom["metadata"]["component"];
    assert_eq!(component["name"], "todo-scanner");
    assert_eq!(component["type"], "application");
    assert_eq!(component["licenses"][0]["expression"], "MIT OR Apache-2.0");
    assert_eq!(component["hashes"][0]["content"], "b".repeat(64));
    let properties = component["properties"].to_string();
    assert!(properties.contains("tree-v1:sha256:") && properties.contains("brokspace:source-commit"));
    // The dependency list is declared incomplete: no adapter has read the code's dependencies.
    assert_eq!(bom["compositions"][0]["aggregate"], "incomplete");
    // No clock and no random serial number: the same input gives the same bytes.
    assert!(bom.get("serialNumber").is_none() && bom["metadata"].get("timestamp").is_none());
    assert_eq!(sbom::render(&bom), sbom::render(&bom.clone()));
}

#[test]
fn prebuilt_releases_are_components_with_their_hashes() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("shard.json"),
        format!(
            r#"{{"name":"a-b","version":"1.0.0","entrypoint":"x","releases":{{"linux-x86_64":{{"url":"https://example.com/dl/a-b-linux","sha256":"{}"}}}}}}"#,
            "AB".repeat(32)
        ),
    )
    .unwrap();
    let analysis = analyze(tmp.path(), &Options::default()).unwrap();
    let bom = sbom::to_value(&analysis.manifest.unwrap(), None, &Provenance::default(), "0.1.0");
    let file = &bom["components"][0];
    assert_eq!(file["type"], "file");
    assert_eq!(file["name"], "a-b-linux");
    assert_eq!(file["hashes"][0]["alg"], "SHA-256");
    assert_eq!(file["hashes"][0]["content"], "ab".repeat(32));
}

#[test]
fn skill_reports_follow_the_same_schema_and_sarif_carries_the_line() {
    let schema = schema();
    for (dir, verdict) in [("benign/code-review", Verdict::Passed), ("malicious/ignores-the-user", Verdict::Failed)] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/skill-fixtures").join(dir);
        let report = brok_shard_check::skills::check_skill(&path, &Options::default()).unwrap();
        assert_eq!(report.verdict, verdict);
        let value: Value = serde_json::from_str(&report_json::render(&report)).unwrap();
        let errors = support::validate(&schema, &value);
        assert!(errors.is_empty(), "{errors:#?}");
        assert_eq!(value["subject"]["kind"], "skill");
        assert!(value["limitations"][0].as_str().unwrap().contains("heuristic"));
        let log = sarif::to_value(&report);
        let rules = log["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r["id"] == "skill.heuristic.bypass" && r["properties"]["precision"] == "low"));
        for result in log["runs"][0]["results"].as_array().unwrap() {
            assert_eq!(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "SKILL.md");
            assert!(result["locations"][0]["physicalLocation"]["region"]["startLine"].as_u64().unwrap() > 1);
        }
    }
}
