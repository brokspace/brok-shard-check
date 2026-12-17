//! The software bill of materials, CycloneDX 1.6 JSON (see `docs/adr/0001-sbom-format.md`).
//!
//! It lists what the package declares and nothing it cannot read: the shard itself, with its tree digest and, when the
//! caller gave it, the digest of the published artifact; and the prebuilt binaries named by `releases`, with their
//! SHA-256. It does not list the dependencies of the code: language adapters (brokspace/brok#91) bring that, and until
//! then the BOM says so with a composition of aggregate `incomplete`. It is deterministic: no timestamp, no random
//! serial number.

use brok_sdk::ShardManifest;
use serde_json::{Value, json};

use crate::model::Provenance;

/// Builds the BOM of a manifest and the facts about its package.
pub fn to_value(
    manifest: &ShardManifest,
    tree_digest: Option<&str>,
    provenance: &Provenance,
    checker_version: &str,
    pockets: &[crate::pockets::Summary],
) -> Value {
    let reference = format!("pkg:generic/{}@{}", manifest.name, manifest.version);
    let mut component = json!({
        "type": if manifest.has_process() { "application" } else { "data" },
        "bom-ref": reference,
        "name": manifest.name,
        "version": manifest.version.to_string(),
        "purl": reference,
    });
    if !manifest.description.is_empty() {
        component["description"] = json!(manifest.description);
    }
    if let Some(license) = manifest.license.as_deref().filter(|l| !l.trim().is_empty()) {
        component["licenses"] = json!([{ "expression": license }]);
    }
    if let Some(hex) = provenance.artifact_digest.as_deref().and_then(|d| d.strip_prefix("sha256:")) {
        component["hashes"] = json!([{ "alg": "SHA-256", "content": hex }]);
    }
    let mut references = Vec::new();
    if let Some(repository) = &manifest.repository {
        references.push(json!({ "type": "vcs", "url": repository }));
    }
    if !references.is_empty() {
        component["externalReferences"] = Value::Array(references);
    }
    let mut properties = Vec::new();
    if let Some(digest) = tree_digest {
        properties.push(json!({ "name": "brokspace:tree-digest", "value": digest }));
    }
    for (name, value) in [
        ("brokspace:source-repository", &provenance.repository),
        ("brokspace:source-commit", &provenance.commit),
        ("brokspace:source-tag", &provenance.tag),
    ] {
        if let Some(value) = value {
            properties.push(json!({ "name": name, "value": value }));
        }
    }
    if !properties.is_empty() {
        component["properties"] = Value::Array(properties);
    }

    // Prebuilt binaries the manifest names, in platform order (the map is sorted).
    let mut files: Vec<Value> = manifest
        .releases
        .iter()
        .map(|(platform, asset)| {
            let name = asset.url.rsplit('/').next().unwrap_or(&asset.url);
            json!({
                "type": "file",
                "bom-ref": format!("{reference}#release/{platform}"),
                "name": name,
                "hashes": [{ "alg": "SHA-256", "content": asset.sha256.to_ascii_lowercase() }],
                "externalReferences": [{ "type": "distribution", "url": asset.url }],
                "properties": [{ "name": "brokspace:platform", "value": platform }],
            })
        })
        .collect();
    // Pocket Contexts, as data components named by their folder, with the digest of their sources.
    for pocket in pockets {
        files.push(json!({
            "type": "data",
            "bom-ref": format!("{reference}#context/{}", pocket.name),
            "name": pocket.name,
            "properties": [
                { "name": "brokspace:path", "value": pocket.path },
                { "name": "brokspace:source-digest", "value": pocket.source_digest },
                { "name": "brokspace:pocket-items", "value": pocket.items.to_string() },
                { "name": "brokspace:pocket-tokens", "value": pocket.tokens.to_string() },
                { "name": "brokspace:pocket-budget-tokens", "value": pocket.budget_tokens.to_string() },
            ],
        }));
    }

    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": { "components": [{
                "type": "application",
                "name": "brok-shard-check",
                "version": checker_version,
                "authors": [{ "name": "Brokspace contributors" }],
            }] },
            "component": component,
        },
        "components": files,
        "dependencies": [{ "ref": reference, "dependsOn": [] }],
        "compositions": [{
            "aggregate": "incomplete",
            "assemblies": [reference],
            "dependencies": [reference],
        }],
    });
    if bom["components"].as_array().is_some_and(Vec::is_empty) {
        bom.as_object_mut().expect("a BOM is an object").remove("components");
    }
    bom
}

/// The BOM as pretty JSON with a trailing newline.
pub fn render(value: &Value) -> String {
    let mut json = serde_json::to_string_pretty(value).expect("a BOM is always serializable");
    json.push('\n');
    json
}
