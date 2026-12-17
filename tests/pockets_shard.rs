//! The `pocket.*` rules of the baseline ruleset on shards that ship Pocket Contexts.

use std::path::Path;

use brok_shard_check::model::{Report, Status, Verdict};
use brok_shard_check::{Options, PROFILE_PUBLIC_REGISTRY, analyze, check, sarif};

const MANIFEST: &str = r#"{
  "name": "acme-contexts",
  "version": "1.0.0",
  "description": "Notes about Acme services",
  "license": "MIT",
  "repository": "https://github.com/acme/acme-contexts",
  "brok": ">=0.30",
  "contexts": ["contexts"]
}"#;

fn vector(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/pockets/valid").join(name)
}

/// A shard with the valid vectors `minimal` and `linked` as pockets (and their `pocket.json`).
fn shard(manifest: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("shard.json"), manifest).unwrap();
    for name in ["minimal", "linked"] {
        copy(&vector(name), &tmp.path().join("contexts").join(name));
    }
    tmp
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_dir() {
            copy(&entry.path(), &to.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

fn run(dir: &Path, profile: &str) -> Report {
    check(dir, &Options { profile: profile.to_owned(), ..Options::default() }).unwrap()
}

fn status(report: &Report, rule: &str) -> Status {
    report.findings.iter().filter(|f| f.rule_id == rule).map(|f| f.status).max().unwrap()
}

#[test]
fn a_contexts_shard_passes_both_profiles() {
    let tmp = shard(MANIFEST);
    for profile in ["default", PROFILE_PUBLIC_REGISTRY] {
        let report = run(tmp.path(), profile);
        let bad: Vec<_> =
            report.findings.iter().filter(|f| !matches!(f.status, Status::Passed | Status::NotApplicable)).collect();
        assert_eq!(report.verdict, Verdict::Passed, "{profile}: {bad:#?}");
        assert_eq!(report.ruleset.version, "1.1.0");
        for rule in ["pocket.structure", "pocket.limit", "pocket.link", "pocket.secret", "pocket.digest"] {
            assert_eq!(status(&report, rule), Status::Passed, "{rule}");
        }
    }
}

#[test]
fn shards_without_contexts_get_not_applicable() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/valid-skills");
    let report = run(&fixture, "default");
    assert_eq!(report.verdict, Verdict::Passed);
    for rule in ["pocket.structure", "pocket.digest"] {
        assert_eq!(status(&report, rule), Status::NotApplicable);
    }
}

#[test]
fn a_shard_with_skills_and_contexts_gets_both() {
    let tmp =
        shard(&MANIFEST.replace(r#""contexts": ["contexts"]"#, r#""contexts": ["contexts"], "skills": ["skills"]"#));
    let report = run(tmp.path(), "default");
    assert_eq!(status(&report, "skills.directory"), Status::Failed);
    assert_eq!(status(&report, "pocket.structure"), Status::Passed);
    std::fs::create_dir_all(tmp.path().join("skills/review")).unwrap();
    std::fs::write(tmp.path().join("skills/review/SKILL.md"), "---\nname: review\ndescription: d\n---\nBody.\n")
        .unwrap();
    let report = run(tmp.path(), "default");
    assert_eq!(status(&report, "skills.directory"), Status::Passed);
    assert_eq!(status(&report, "pocket.digest"), Status::Passed);
}

#[test]
fn a_stale_or_missing_pocket_json_fails_the_digest_rule() {
    let tmp = shard(MANIFEST);
    let item = tmp.path().join("contexts/minimal/items/first.md");
    std::fs::write(&item, std::fs::read_to_string(&item).unwrap().replace("Retries", "Every retry")).unwrap();
    let report = run(tmp.path(), "default");
    let finding = report.findings.iter().find(|f| f.rule_id == "pocket.digest").unwrap();
    assert_eq!(finding.status, Status::Failed);
    assert_eq!(finding.location.as_deref(), Some("contexts/minimal/pocket.json"));
    assert!(finding.message.contains("source_digest"), "{}", finding.message);

    std::fs::remove_file(tmp.path().join("contexts/linked/pocket.json")).unwrap();
    let report = run(tmp.path(), "default");
    assert!(report.findings.iter().any(|f| f.rule_id == "pocket.digest"
        && f.location.as_deref() == Some("contexts/linked/pocket.json")
        && f.status == Status::Failed));
}

#[test]
fn findings_point_at_the_item_file_and_line_in_sarif() {
    let tmp = shard(MANIFEST);
    std::fs::write(
        tmp.path().join("contexts/minimal/items/first.md"),
        "---\ntitle: An item\nkind: note\n---\n\nRetries need a key.\nConnect with password = hunter2hunter2.\nSee [x](../../../etc/passwd).\n",
    )
    .unwrap();
    let report = run(tmp.path(), "default");
    assert_eq!(report.verdict, Verdict::Failed);
    let at = |rule: &str| {
        let f = report.findings.iter().find(|f| f.rule_id == rule && f.status == Status::Failed).unwrap();
        (f.location.clone().unwrap(), f.line)
    };
    assert_eq!(at("pocket.secret"), ("contexts/minimal/items/first.md".to_owned(), Some(7)));
    assert_eq!(at("pocket.link"), ("contexts/minimal/items/first.md".to_owned(), Some(8)));
    assert_eq!(status(&report, "pocket.digest"), Status::NotRun);

    let log = sarif::to_value(&report);
    let results = log["runs"][0]["results"].as_array().unwrap();
    let secret = results.iter().find(|r| r["ruleId"] == "pocket.secret").unwrap();
    let location = &secret["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "contexts/minimal/items/first.md");
    assert_eq!(location["region"]["startLine"], 7);
}

#[test]
fn an_unknown_key_is_located_and_coded() {
    let tmp = shard(MANIFEST);
    let path = tmp.path().join("contexts/minimal/POCKET.md");
    std::fs::write(&path, std::fs::read_to_string(&path).unwrap().replace("topics:", "colour: red\ntopics:")).unwrap();
    let report = run(tmp.path(), "default");
    let f = report.findings.iter().find(|f| f.rule_id == "pocket.structure" && f.status == Status::Failed).unwrap();
    assert_eq!((f.location.as_deref(), f.line), (Some("contexts/minimal/POCKET.md"), Some(4)));
    assert!(f.message.starts_with("[unknown_key]"), "{}", f.message);
}

#[test]
fn the_sbom_lists_pockets_as_data_components() {
    let tmp = shard(MANIFEST);
    let analysis = analyze(tmp.path(), &Options::default()).unwrap();
    let names: Vec<&str> = analysis.pockets.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["linked", "minimal"]);
    let bom = brok_shard_check::sbom::to_value(
        &analysis.manifest.unwrap(),
        None,
        &Default::default(),
        "0",
        &analysis.pockets,
    );
    let components = bom["components"].as_array().unwrap();
    assert_eq!(components.len(), 2);
    assert!(components.iter().all(|c| c["type"] == "data"));
    assert_eq!(components[1]["bom-ref"], "pkg:generic/acme-contexts@1.0.0#context/minimal");
}
