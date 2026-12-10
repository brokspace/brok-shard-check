//! `verify-attestation` and `policy` as commands: exit status and output.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brok-shard-check")).args(args).output().unwrap()
}

fn bundle() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/attest/brok-v0.26.0-linux-x86_64.sigstore.json")
        .display()
        .to_string()
}

const DIGEST: &str = "sha256:5090204c572d891ddbc37e0ea88b04f5d940c72f56331c51a3b8616ce2983719";

#[test]
fn verify_attestation_succeeds_and_says_what_it_did_not_check() {
    let out = run(&["verify-attestation", "--bundle", &bundle(), "--digest", DIGEST, "--repository", "brokspace/brok"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("verified: sha256:5090"), "{text}");
    assert!(text.contains("provenance:  verified"), "{text}");
    assert!(text.contains("Not checked: certificate revocation"), "{text}");
}

#[test]
fn verify_attestation_json_and_a_real_artifact_file() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("artifact");
    std::fs::write(&file, b"not the released binary").unwrap();
    let out = run(&[
        "verify-attestation",
        "--bundle",
        &bundle(),
        "--artifact",
        &file.display().to_string(),
        "--repository",
        "brokspace/brok",
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verified"], false);
    assert_eq!(v["error"]["code"], "subject_mismatch");
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&tmp.path().display().to_string()));
}

#[test]
fn verify_attestation_json_for_a_success() {
    let out = run(&[
        "verify-attestation",
        "--bundle",
        &bundle(),
        "--digest",
        DIGEST,
        "--repository",
        "brokspace/brok",
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["verified"], true);
    assert_eq!(v["result"]["signer"]["repository"], "brokspace/brok");
    assert!(v["result"]["provenance"]["commit"].is_string());
}

#[test]
fn a_repository_is_required_unless_any_is_explicit() {
    assert_eq!(run(&["verify-attestation", "--bundle", &bundle(), "--digest", DIGEST]).status.code(), Some(2));
    let out = run(&["verify-attestation", "--bundle", &bundle(), "--digest", DIGEST, "--any-repository"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_missing_bundle_is_an_error_not_a_pass() {
    let out =
        run(&["verify-attestation", "--bundle", "/nonexistent/x.json", "--digest", DIGEST, "--repository", "a/b"]);
    assert_eq!(out.status.code(), Some(3));
}

fn install_answer(dir: &Path, official: bool, signature: bool, with_hub_verdict: Option<(&str, &[&str])>) -> String {
    let digest = DIGEST;
    let mut answer = serde_json::json!({
        "namespace": "acme", "name": "tool", "version": "1.0.0", "digest": digest, "official": official,
        "packageModeration": "active", "versionModeration": "active",
        "sources": [{"provider": "github_releases", "externalId": "brokspace/brok", "ref": "https://example.invalid/a", "digest": digest}],
        "evidence": {"verdict": "passed", "analyzedDigest": digest, "checkerVersion": "0.1.0", "rulesetVersion": "1.0.0",
                     "signatureVerified": signature, "provenanceVerified": signature, "policyPassed": true},
        "installCommand": "brok shard install acme/tool",
        "unknownFieldFromAFutureHub": 1
    });
    if let Some((decision, codes)) = with_hub_verdict {
        answer["policy"] = serde_json::json!({
            "ruleset": {"id": "hub-policy", "version": "1.0.0"}, "decision": decision, "tier": "community",
            "reasons": codes.iter().map(|c| serde_json::json!({"code": c, "severity": "deny", "message": "x"})).collect::<Vec<_>>()
        });
    }
    let path = dir.join(format!("answer-{official}-{signature}.json"));
    std::fs::write(&path, answer.to_string()).unwrap();
    path.display().to_string()
}

#[test]
fn policy_reproduces_the_hubs_verdict() {
    let tmp = tempfile::tempdir().unwrap();
    let input = install_answer(tmp.path(), false, false, Some(("allow", &[])));
    let out = run(&["policy", "--input", &input]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("reproduced"));
}

#[test]
fn policy_exits_nonzero_when_the_hub_says_something_else() {
    let tmp = tempfile::tempdir().unwrap();
    let input = install_answer(tmp.path(), false, false, Some(("deny", &["blocked"])));
    assert_eq!(run(&["policy", "--input", &input]).status.code(), Some(6));
}

#[test]
fn policy_official_needs_the_signature_and_a_local_result_can_supply_it() {
    let tmp = tempfile::tempdir().unwrap();
    let input = install_answer(tmp.path(), true, false, None);
    // Without a signature: deny.
    assert_eq!(run(&["policy", "--input", &input]).status.code(), Some(1));
    // With the local verification of the real bundle about the same digest: allow.
    let verified = run(&[
        "verify-attestation",
        "--bundle",
        &bundle(),
        "--digest",
        DIGEST,
        "--repository",
        "brokspace/brok",
        "--format",
        "json",
    ]);
    let result = tmp.path().join("result.json");
    std::fs::write(&result, &verified.stdout).unwrap();
    let out = run(&["policy", "--input", &input, "--attestation-result", &result.display().to_string()]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    // A failed verification must not supply it.
    let failed = run(&[
        "verify-attestation",
        "--bundle",
        &bundle(),
        "--digest",
        DIGEST,
        "--repository",
        "other/repo",
        "--format",
        "json",
    ]);
    std::fs::write(&result, &failed.stdout).unwrap();
    let out = run(&["policy", "--input", &input, "--attestation-result", &result.display().to_string()]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn policy_observed_digest_swap_is_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let input = install_answer(tmp.path(), false, false, None);
    let other = format!("sha256:{}", "1".repeat(64));
    let out = run(&["policy", "--input", &input, "--observed-digest", &other, "--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("digest_changed"));
}
