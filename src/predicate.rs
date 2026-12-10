//! The predicate of the attestation a trusted release workflow signs about a checked artifact
//! (`https://brokspace.org/shard-check/v1`, see `docs/predicate.md`). The subject of the statement is the published
//! artifact, so the attestation binds the artifact digest; the predicate binds what was checked and what the checker
//! said, and refers to the report and the SBOM by digest. The repository, commit, workflow identity, issuer and time come
//! from the signing certificate and the transparency log, not from this file.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::model::Report;

/// The predicate type URI.
pub const PREDICATE_TYPE: &str = "https://brokspace.org/shard-check/v1";

/// `sha256:<hex>` of bytes.
pub fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

/// Builds the predicate from the exact bytes of the report (JSON, as `check --format json` writes it) and, when there
/// is one, of the SBOM. The digests are of those bytes, so a consumer who holds the files can check them.
pub fn build(report_bytes: &[u8], sbom_bytes: Option<&[u8]>) -> Result<Value, String> {
    let report: Report =
        serde_json::from_slice(report_bytes).map_err(|e| format!("the report is not a checker report: {e}"))?;
    let mut predicate = json!({
        "checker": { "name": report.checker.name, "version": report.checker.version },
        "ruleset": { "id": report.ruleset.id, "version": report.ruleset.version, "profile": report.ruleset.profile },
        "verdict": report.verdict.as_str(),
        "subject": {
            "kind": serde_json::to_value(report.subject.kind).map_err(|e| e.to_string())?,
            "name": report.subject.name,
            "version": report.subject.version,
            "treeDigest": report.subject.tree_digest,
        },
        "report": { "schemaVersion": report.schema_version, "digest": digest_of(report_bytes) },
        "limitations": report.limitations,
    });
    if let Some(bytes) = sbom_bytes {
        let sbom: Value = serde_json::from_slice(bytes).map_err(|e| format!("the SBOM is not JSON: {e}"))?;
        predicate["sbom"] = json!({
            "format": sbom["bomFormat"],
            "specVersion": sbom["specVersion"],
            "digest": digest_of(bytes),
        });
    }
    if let Some(provenance) = &report.provenance {
        predicate["source"] = serde_json::to_value(provenance).map_err(|e| e.to_string())?;
    }
    Ok(predicate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_of_the_bytes_given() {
        assert_eq!(digest_of(b""), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert!(build(b"{}", None).is_err());
    }
}
