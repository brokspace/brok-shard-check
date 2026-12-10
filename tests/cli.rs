//! The `brok-shard-check` binary: exit status and output.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brok-shard-check")).args(args).output().unwrap()
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name).display().to_string()
}

#[test]
fn a_valid_package_exits_zero_and_says_what_passed_means() {
    let out = run(&["check", &fixture("valid-process"), "--profile", "public-registry"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ruleset brokspace-baseline 1.0.0"), "{text}");
    assert!(text.contains("result: passed"));
    assert!(text.contains("does not mean the shard is safe"), "{text}");
}

#[test]
fn a_failing_package_exits_one_and_names_the_rule() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("shard.json"), r#"{"name":"A","version":"1.0.0","entrypoint":"x"}"#).unwrap();
    let out = run(&["check", &tmp.path().display().to_string()]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("manifest.name"), "{text}");
    assert!(text.contains("result: failed"));
    // No local path in the report.
    assert!(!text.contains(&tmp.path().display().to_string()));
}

#[test]
fn usage_and_environment_errors_have_their_own_status() {
    assert_eq!(run(&["check"]).status.code(), Some(2));
    let out = run(&["check", &fixture("valid-process"), "--profile", "nope"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown profile"));
    assert_eq!(run(&["check", "/definitely/not/here"]).status.code(), Some(3));
}

#[test]
fn digest_prints_the_tree_hash_and_refuses_what_has_none() {
    let out = run(&["digest", &fixture("valid-skills")]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).trim().starts_with("tree-v1:sha256:"));
    assert_eq!(run(&["digest", "/definitely/not/here"]).status.code(), Some(3));
}

#[test]
fn rules_lists_a_profile() {
    let out = run(&["rules", "--profile", "public-registry"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("perm.rationale") && text.contains("pkg.symlink"));
    let default = String::from_utf8_lossy(&run(&["rules"]).stdout).into_owned();
    assert!(!default.contains("perm.rationale"));
}

#[test]
fn formats_and_the_exit_status_are_independent() {
    for format in ["json", "sarif"] {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("shard.json"), r#"{"name":"A","version":"1.0.0","entrypoint":"x"}"#).unwrap();
        let out = run(&["check", &tmp.path().display().to_string(), "--format", format]);
        assert_eq!(out.status.code(), Some(1), "{format}");
        let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(value.is_object());
    }
}

#[test]
fn output_goes_to_a_file_and_provenance_is_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("report.json");
    let out = run(&[
        "check",
        &fixture("valid-skills"),
        "--format",
        "json",
        "-o",
        &file.display().to_string(),
        "--tag",
        "v1",
        "--repository",
        "acme/skills",
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(value["provenance"]["repository"], "acme/skills");
    let bad = run(&["check", &fixture("valid-skills"), "--commit", "nothex"]);
    assert_eq!(bad.status.code(), Some(3));
}

#[test]
fn sbom_prints_cyclonedx_and_needs_a_manifest() {
    let out = run(&["sbom", &fixture("valid-process"), "--artifact-digest", &format!("sha256:{}", "c".repeat(64))]);
    assert_eq!(out.status.code(), Some(0));
    let bom: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    let tmp = tempfile::tempdir().unwrap();
    assert_eq!(run(&["sbom", &tmp.path().display().to_string()]).status.code(), Some(3));
}
