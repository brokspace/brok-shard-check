//! The `verify-attestation` and `policy` commands.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use brok_shard_check::attest::{self, Expected, GITHUB_ACTIONS_ISSUER, MAX_BUNDLE_BYTES, TrustedRoot};
use brok_shard_check::policy::{Decision, Evidence, HubRuleset, PolicyInput, evaluate};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// How to print.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Out {
    /// For a person.
    Text,
    /// For tools.
    Json,
}

/// Arguments of `verify-attestation`.
#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// The Sigstore bundle (`*.sigstore.json`, as `gh attestation download` and `actions/attest-build-provenance` write).
    #[arg(long)]
    bundle: PathBuf,
    /// The artifact the bundle must be about: its SHA-256 is computed here.
    #[arg(long, conflicts_with = "digest", required_unless_present = "digest")]
    artifact: Option<PathBuf>,
    /// The artifact's digest, `sha256:` and 64 hex characters, when the file is not at hand.
    #[arg(long)]
    digest: Option<String>,
    /// `owner/repo` of the workflow that must have signed.
    #[arg(long, conflicts_with = "any_repository", required_unless_present = "any_repository")]
    repository: Option<String>,
    /// Accept a signer from any repository (the result then tells you which).
    #[arg(long)]
    any_repository: bool,
    /// Only this workflow file may have signed, for example `.github/workflows/release.yml`.
    #[arg(long)]
    workflow: Option<String>,
    /// The commit the workflow must have run at.
    #[arg(long)]
    commit: Option<String>,
    /// The git ref the workflow must have run at, for example `refs/tags/v1.0.0`.
    #[arg(long = "ref")]
    reference: Option<String>,
    /// The OIDC issuer the certificate must name.
    #[arg(long, default_value = GITHUB_ACTIONS_ISSUER)]
    issuer: String,
    /// The predicate type the statement must have, for example `https://slsa.dev/provenance/v1`.
    #[arg(long)]
    predicate_type: Option<String>,
    /// A Sigstore `trusted_root.json` to pin instead of the public-good root compiled into this program.
    #[arg(long)]
    trusted_root: Option<PathBuf>,
    /// `text` or `json`.
    #[arg(long, value_enum, default_value = "text")]
    format: Out,
}

/// Arguments of `policy`.
#[derive(Debug, Args)]
pub struct PolicyArgs {
    /// The Hub's install answer for a version (`GET .../versions/{version}/install`), saved as JSON.
    #[arg(long)]
    input: PathBuf,
    /// A ruleset file instead of the one compiled in (for example `GET /api/v1/policy/ruleset` saved to disk).
    #[arg(long)]
    ruleset: Option<PathBuf>,
    /// The digest of the artifact you hold (`sha256:...`): a different one under the same version is refused.
    #[arg(long)]
    observed_digest: Option<String>,
    /// The JSON output of `verify-attestation`, run locally: its result replaces the Hub's claim about the signature
    /// and provenance (a verified signature, and provenance only when the statement is SLSA provenance).
    #[arg(long)]
    attestation_result: Option<PathBuf>,
    /// `text` or `json`.
    #[arg(long, value_enum, default_value = "text")]
    format: Out,
}

fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    Ok(bytes)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            return Ok(format!("sha256:{}", hex::encode(hasher.finalize())));
        }
        hasher.update(&buffer[..n]);
    }
}

/// `verify-attestation`. Exit status: 0 verified, 1 not verified, 3 an error that is not about the bundle.
pub fn verify(args: VerifyArgs) -> Result<ExitCode, String> {
    let digest = match (&args.artifact, &args.digest) {
        (Some(path), _) => sha256_file(path)?,
        (None, Some(digest)) => digest.clone(),
        (None, None) => return Err("give --artifact or --digest".into()),
    };
    let bundle = String::from_utf8(read_limited(&args.bundle, MAX_BUNDLE_BYTES)?)
        .map_err(|_| "the bundle is not UTF-8".to_owned())?;
    let (root, root_name) = match &args.trusted_root {
        Some(path) => {
            let text = String::from_utf8(read_limited(path, 1024 * 1024)?)
                .map_err(|_| "the trusted root is not UTF-8".to_owned())?;
            (TrustedRoot::from_json(&text).map_err(|e| e.to_string())?, format!("file {}", path.display()))
        }
        None => {
            (TrustedRoot::sigstore_public_good(), format!("Sigstore public good, as of {}", attest::PUBLIC_GOOD_DATE))
        }
    };
    let expected = Expected {
        subject_digest: digest.clone(),
        issuer: args.issuer.clone(),
        repository: args.repository.clone(),
        any_repository: args.any_repository,
        workflow_path: args.workflow.clone(),
        commit: args.commit.clone(),
        reference: args.reference.clone(),
        predicate_type: args.predicate_type.clone(),
    };
    let outcome = attest::verify(&bundle, &root, &expected);
    match (&outcome, args.format) {
        (Ok(v), Out::Json) => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": true, "trustedRoot": root_name, "result": v, "limitations": limitations(),
            }))
            .expect("serializes")
        ),
        (Err(e), Out::Json) => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": false, "trustedRoot": root_name, "subjectDigest": digest,
                "error": { "code": e.code(), "message": e.to_string() }, "limitations": limitations(),
            }))
            .expect("serializes")
        ),
        (Ok(v), Out::Text) => {
            println!("verified: {} is signed by {}", v.subject_digest, v.signer.subject);
            println!("  issuer:      {}", v.signer.issuer);
            println!("  repository:  {}", v.signer.repository.as_deref().unwrap_or("(not stated)"));
            println!("  commit:      {}", v.signer.commit.as_deref().unwrap_or("(not stated)"));
            println!("  predicate:   {}", v.predicate_type);
            println!(
                "  signed at:   {} (Unix time, as the transparency log recorded it, entry {})",
                v.signed_at, v.log_index
            );
            println!(
                "  inclusion proof verified: {}",
                if v.inclusion_proof_verified { "yes" } else { "no (signed entry timestamp only)" }
            );
            match &v.provenance {
                Some(p) => println!(
                    "  provenance:  verified for {} {} at {}",
                    p.workflow_path,
                    p.reference,
                    p.commit.as_deref().unwrap_or("(no commit)")
                ),
                None => {
                    println!("  provenance:  not verified (this statement is not SLSA provenance: a signature only)")
                }
            }
            println!("  trusted root: {root_name}");
            for line in limitations() {
                println!("  note: {line}");
            }
        }
        (Err(e), Out::Text) => eprintln!("not verified ({}): {e}", e.code()),
    }
    Ok(ExitCode::from(if outcome.is_ok() { 0 } else { 1 }))
}

fn limitations() -> Vec<&'static str> {
    vec![
        "Verified offline against the pinned root: the certificate chain, the log's signed entry timestamp, the inclusion proof and checkpoint (when present), the DSSE signature and the subject digest.",
        "Not checked: certificate revocation (Fulcio certificates are valid for minutes and are judged at the time the log recorded), embedded certificate transparency timestamps, RFC 3161 timestamp authorities, and the content of the build itself. A signature says who signed an artifact, not that it is safe.",
    ]
}

/// `policy`. Exit status: 0 allow, 5 warn, 1 deny, 6 the local verdict differs from the Hub's, 3 an error.
pub fn policy(args: PolicyArgs) -> Result<ExitCode, String> {
    let text = String::from_utf8(read_limited(&args.input, 4 * 1024 * 1024)?)
        .map_err(|_| "the input is not UTF-8".to_owned())?;
    let value: Value = serde_json::from_str(&text).map_err(|e| format!("the input is not JSON: {e}"))?;
    let mut input: PolicyInput =
        serde_json::from_value(value.clone()).map_err(|e| format!("the input is not a Hub install answer: {e}"))?;
    if let Some(digest) = &args.observed_digest {
        input.observed_digest = Some(digest.clone());
    }
    let ruleset = match &args.ruleset {
        Some(path) => {
            let text = String::from_utf8(read_limited(path, 1024 * 1024)?)
                .map_err(|_| "the ruleset is not UTF-8".to_owned())?;
            HubRuleset::from_json(&text).map_err(|e| format!("the ruleset is not valid: {e}"))?
        }
        None => HubRuleset::bundled(),
    };
    if let Some(path) = &args.attestation_result {
        let text =
            String::from_utf8(read_limited(path, 1024 * 1024)?).map_err(|_| "the result is not UTF-8".to_owned())?;
        let result: Value = serde_json::from_str(&text).map_err(|e| format!("not a verify-attestation result: {e}"))?;
        let evidence = &mut input.evidence;
        let verified = result["verified"].as_bool().unwrap_or(false)
            && result["result"]["subjectDigest"].as_str() == Some(input.digest.as_str());
        *evidence = Evidence {
            signature_verified: verified,
            provenance_verified: verified && !result["result"]["provenance"].is_null(),
            ..evidence.clone()
        };
    }
    let verdict = evaluate(&input, &ruleset);
    let hub = value.get("policy").filter(|p| !p.is_null());
    let hub_matches = hub.map(|hub| {
        let codes = |v: &Value| -> Vec<String> {
            v["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r["code"].as_str().map(str::to_owned))
                .collect()
        };
        hub["decision"] == json!(verdict.decision)
            && codes(hub) == verdict.reasons.iter().map(|r| r.code.clone()).collect::<Vec<_>>()
    });
    match args.format {
        Out::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "verdict": verdict, "hubVerdictReproduced": hub_matches }))
                .expect("serializes")
        ),
        Out::Text => {
            println!(
                "{} {} -> {} ({} tier)",
                verdict.ruleset.id,
                verdict.ruleset.version,
                verdict.decision.as_str(),
                verdict.tier
            );
            for r in &verdict.reasons {
                println!("  {:<5} {:<26} {}", r.severity.as_str(), r.code, r.message);
            }
            match hub_matches {
                Some(true) => println!("the Hub's verdict in the input is reproduced"),
                Some(false) => println!("the Hub's verdict in the input is NOT reproduced locally"),
                None => {}
            }
            println!("A verdict says which published rules the evidence meets. It does not say the package is safe.");
        }
    }
    Ok(ExitCode::from(match (hub_matches, verdict.decision) {
        (Some(false), _) => 6,
        (_, Decision::Allow) => 0,
        (_, Decision::Warn) => 5,
        (_, Decision::Deny) => 1,
    }))
}

/// `lint-workflows`. Exit status: 0 clean, 1 findings, 3 an error.
pub fn lint_workflows(paths: &[PathBuf], format: Out) -> Result<ExitCode, String> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
                .collect();
            entries.sort();
            files.extend(entries);
        } else {
            files.push(path.clone());
        }
    }
    if files.is_empty() {
        return Err("no workflow files given".into());
    }
    let mut findings = Vec::new();
    for file in &files {
        let text = String::from_utf8(read_limited(file, 1024 * 1024)?)
            .map_err(|_| format!("{} is not UTF-8", file.display()))?;
        let name = file.file_name().map_or_else(|| file.display().to_string(), |n| n.to_string_lossy().into_owned());
        findings.extend(brok_shard_check::workflows::lint(&name, &text));
    }
    match format {
        Out::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "files": files.len(), "findings": findings })).expect("serializes")
        ),
        Out::Text => {
            for f in &findings {
                println!(
                    "{} {}{}: {}",
                    f.rule,
                    f.file,
                    f.job.as_ref().map(|j| format!(" (job {j})")).unwrap_or_default(),
                    f.message
                );
            }
            println!("{} workflow file(s), {} finding(s)", files.len(), findings.len());
        }
    }
    Ok(ExitCode::from(u8::from(!findings.is_empty())))
}
