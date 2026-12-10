//! Verification of a real GitHub Artifact Attestation (the release of brokspace/brok v0.26.0, a public repository)
//! against the compiled-in public-good Sigstore root, and the ways it must fail.

use brok_shard_check::attest::{AttestError, Expected, TrustedRoot, verify};
use serde_json::Value;

const BUNDLE: &str = include_str!("fixtures/attest/brok-v0.26.0-linux-x86_64.sigstore.json");
const DIGEST: &str = "sha256:5090204c572d891ddbc37e0ea88b04f5d940c72f56331c51a3b8616ce2983719";
const COMMIT: &str = "f4344cf0f936f26b9b6cf8b73eac0c5de48e8f1a";

fn expected() -> Expected {
    Expected::github(DIGEST, "brokspace/brok")
}

fn code(bundle: &str, expected: &Expected) -> &'static str {
    verify(bundle, &TrustedRoot::sigstore_public_good(), expected).expect_err("must be refused").code()
}

/// The fixture as JSON, changed by `edit`, as text.
fn tampered(edit: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(BUNDLE).unwrap();
    edit(&mut value);
    value.to_string()
}

#[test]
fn a_real_attestation_verifies() {
    let v = verify(BUNDLE, &TrustedRoot::sigstore_public_good(), &expected()).expect("verifies");
    assert_eq!(v.subject_digest, DIGEST);
    assert_eq!(v.predicate_type, "https://slsa.dev/provenance/v1");
    assert_eq!(v.signed_at, 1_796_868_758);
    assert!(v.inclusion_proof_verified);
    assert_eq!(v.signer.issuer, "https://token.actions.githubusercontent.com");
    assert_eq!(v.signer.repository.as_deref(), Some("brokspace/brok"));
    assert_eq!(v.signer.commit.as_deref(), Some(COMMIT));
    assert_eq!(v.signer.reference.as_deref(), Some("refs/tags/v0.26.0"));
    assert_eq!(v.signer.workflow_path.as_deref(), Some(".github/workflows/release.yml"));
    let p = v.provenance.expect("slsa provenance");
    assert_eq!(p.repository, "brokspace/brok");
    assert_eq!(p.commit.as_deref(), Some(COMMIT));
    assert_eq!(p.runner.as_deref(), Some("github-hosted"));
}

#[test]
fn the_second_subject_of_the_statement_verifies_too() {
    let other = "sha256:ed0f811eef09ae3e9ca7278a06d7611f8803e3a4181ba81c3d0bb0d09c320e9f";
    let e = Expected::github(other, "brokspace/brok");
    assert!(verify(BUNDLE, &TrustedRoot::sigstore_public_good(), &e).is_ok());
}

#[test]
fn a_stricter_expectation_that_holds_verifies() {
    let mut e = expected();
    e.workflow_path = Some(".github/workflows/release.yml".into());
    e.commit = Some(COMMIT.to_uppercase());
    e.reference = Some("refs/tags/v0.26.0".into());
    e.predicate_type = Some("https://slsa.dev/provenance/v1".into());
    assert!(verify(BUNDLE, &TrustedRoot::sigstore_public_good(), &e).is_ok());
}

#[test]
fn another_artifact_is_refused() {
    let e = Expected::github(&format!("sha256:{}", "0".repeat(64)), "brokspace/brok");
    assert_eq!(code(BUNDLE, &e), "subject_mismatch");
}

#[test]
fn another_repository_is_refused() {
    for repository in ["brokspace/brok-evil", "brokspace/bro", "other/brok"] {
        let e = Expected::github(DIGEST, repository);
        assert_eq!(code(BUNDLE, &e), "identity_mismatch", "{repository}");
    }
}

#[test]
fn another_workflow_commit_ref_issuer_or_predicate_is_refused() {
    let mut e = expected();
    e.workflow_path = Some(".github/workflows/other.yml".into());
    assert_eq!(code(BUNDLE, &e), "identity_mismatch");
    let mut e = expected();
    e.commit = Some("0".repeat(40));
    assert_eq!(code(BUNDLE, &e), "identity_mismatch");
    let mut e = expected();
    e.reference = Some("refs/heads/main".into());
    assert_eq!(code(BUNDLE, &e), "identity_mismatch");
    let mut e = expected();
    e.issuer = "https://accounts.google.com".into();
    assert_eq!(code(BUNDLE, &e), "identity_mismatch");
    let mut e = expected();
    e.predicate_type = Some("https://cyclonedx.org/bom".into());
    assert_eq!(code(BUNDLE, &e), "predicate_type");
}

#[test]
fn an_expectation_without_a_repository_is_refused_unless_it_is_explicit() {
    let mut e = expected();
    e.repository = None;
    assert_eq!(code(BUNDLE, &e), "malformed");
    e.any_repository = true;
    assert!(verify(BUNDLE, &TrustedRoot::sigstore_public_good(), &e).is_ok());
}

#[test]
fn a_changed_statement_breaks_the_signature_and_the_log_entry() {
    // The payload is what the log recorded the hash of, and what the signature covers.
    let text = tampered(|v| {
        let payload = v["dsseEnvelope"]["payload"].as_str().unwrap().to_owned();
        // Same length, other content: flip one base64 character.
        let mut chars: Vec<char> = payload.chars().collect();
        chars[40] = if chars[40] == 'A' { 'B' } else { 'A' };
        v["dsseEnvelope"]["payload"] = Value::String(chars.into_iter().collect());
    });
    assert_eq!(code(&text, &expected()), "tlog_not_verified");
}

#[test]
fn a_swapped_signature_is_refused() {
    let text = tampered(|v| {
        let sig = v["dsseEnvelope"]["signatures"][0]["sig"].as_str().unwrap().to_owned();
        let mut bytes: Vec<char> = sig.chars().collect();
        bytes[20] = if bytes[20] == 'A' { 'B' } else { 'A' };
        v["dsseEnvelope"]["signatures"][0]["sig"] = Value::String(bytes.into_iter().collect());
    });
    assert_eq!(code(&text, &expected()), "tlog_not_verified");
}

#[test]
fn a_forged_time_is_refused() {
    // The signed entry timestamp covers the integrated time.
    let text = tampered(|v| {
        v["verificationMaterial"]["tlogEntries"][0]["integratedTime"] = Value::String("1700000000".into())
    });
    assert_eq!(code(&text, &expected()), "tlog_not_verified");
}

#[test]
fn a_forged_log_body_is_refused() {
    let text = tampered(|v| {
        let body = v["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"].as_str().unwrap().to_owned();
        let mut chars: Vec<char> = body.chars().collect();
        chars[100] = if chars[100] == 'A' { 'B' } else { 'A' };
        v["verificationMaterial"]["tlogEntries"][0]["canonicalizedBody"] = Value::String(chars.into_iter().collect());
    });
    assert_eq!(code(&text, &expected()), "tlog_not_verified");
}

#[test]
fn a_tampered_inclusion_proof_is_refused() {
    let text = tampered(|v| {
        v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][0] =
            Value::String("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
    });
    assert_eq!(code(&text, &expected()), "tlog_not_verified");
}

#[test]
fn a_tampered_certificate_is_refused() {
    let text = tampered(|v| {
        let cert = v["verificationMaterial"]["certificate"]["rawBytes"].as_str().unwrap().to_owned();
        let mut chars: Vec<char> = cert.chars().collect();
        // Inside the certificate's public key or signature.
        chars[300] = if chars[300] == 'A' { 'B' } else { 'A' };
        v["verificationMaterial"]["certificate"]["rawBytes"] = Value::String(chars.into_iter().collect());
    });
    assert!(matches!(code(&text, &expected()), "tlog_not_verified" | "untrusted_certificate" | "malformed"));
}

#[test]
fn a_bundle_without_a_log_entry_is_refused() {
    let text = tampered(|v| v["verificationMaterial"]["tlogEntries"] = Value::Array(vec![]));
    assert_eq!(code(&text, &expected()), "tlog_not_verified");
}

#[test]
fn a_root_that_does_not_hold_the_log_or_the_authority_refuses() {
    // The GitHub internal root has no log and no Fulcio: nothing in it can vouch for this bundle.
    let root = TrustedRoot::from_json(
        r#"{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[],"certificateAuthorities":[]}"#,
    );
    assert!(root.is_err());
}

#[test]
fn a_root_with_another_log_key_refuses() {
    // Same file, but the log's key id replaced: the entry's log is unknown.
    let mut root: Value = serde_json::from_str(include_str!("../src/attest/trust/sigstore-public-good.json")).unwrap();
    for log in root["tlogs"].as_array_mut().unwrap() {
        log["logId"]["keyId"] = Value::String("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
    }
    let root = TrustedRoot::from_json(&root.to_string()).unwrap();
    let err = verify(BUNDLE, &root, &expected()).unwrap_err();
    assert_eq!(err.code(), "tlog_not_verified");
}

#[test]
fn a_root_with_another_authority_refuses() {
    // The compiled-in root with the Fulcio authorities replaced by the GitHub-internal-style one: here, by nothing that
    // signed the certificate. A root whose authorities were all valid only before the signing time refuses too.
    let mut root: Value = serde_json::from_str(include_str!("../src/attest/trust/sigstore-public-good.json")).unwrap();
    for ca in root["certificateAuthorities"].as_array_mut().unwrap() {
        ca["validFor"] = serde_json::json!({"start": "2020-01-01T00:00:00Z", "end": "2021-01-01T00:00:00Z"});
    }
    let root = TrustedRoot::from_json(&root.to_string()).unwrap();
    let err = verify(BUNDLE, &root, &expected()).unwrap_err();
    assert!(matches!(err, AttestError::UntrustedCertificate(_)), "{err}");
}

#[test]
fn garbage_and_oversized_input_is_refused_without_panicking() {
    assert_eq!(code("not json", &expected()), "malformed");
    assert_eq!(code("{}", &expected()), "malformed");
    assert_eq!(code(&"x".repeat(2 * 1024 * 1024), &expected()), "malformed");
    let e = Expected::github("sha256:xyz", "brokspace/brok");
    assert_eq!(code(BUNDLE, &e), "malformed");
}

#[test]
fn an_envelope_for_a_message_signature_is_not_supported_rather_than_accepted() {
    let text = tampered(|v| {
        v.as_object_mut().unwrap().remove("dsseEnvelope");
        v["messageSignature"] = serde_json::json!({});
    });
    assert_eq!(code(&text, &expected()), "unsupported");
}
