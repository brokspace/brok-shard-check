//! Reproducible checks for Brokspace shards and skills.
//!
//! - [`check`]: runs the rules of a profile of the [baseline ruleset](ruleset) on a package directory and returns a
//!   [`Report`](model::Report).
//! - [`treehash`]: the canonical tree hash (`tree-v1`) and its limits.
//!
//! What the checker never does: run any code of the package (`build.command`, the entrypoint, scripts), follow a
//! link, or touch the network. Two runs on the same files with the same checker and ruleset versions give the same
//! report: it holds no clock, no environment and no local path.

pub mod adapters;
pub mod attest;
pub mod checks;
pub mod inventory;
pub mod model;
pub mod outcomes;
pub mod pockets;
pub mod policy;
pub mod predicate;
pub mod report_json;
pub mod report_text;
pub mod ruleset;
pub mod sarif;
pub mod sbom;
pub mod skills;
pub mod treehash;
pub mod workflows;

use std::path::Path;

use inventory::Inventory;
use model::{Checker, Provenance, Report, RulesetRef, Subject, SubjectKind, Verdict};
use outcomes::Outcomes;
use treehash::Limits;

/// The name of this tool in reports.
pub const CHECKER_NAME: &str = "brok-shard-check";
/// The version of this tool in reports.
pub const CHECKER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The default profile: is this a valid shard package.
pub const PROFILE_DEFAULT: &str = "default";
/// What the public registry asks of a package.
pub const PROFILE_PUBLIC_REGISTRY: &str = "public-registry";

/// Why a check could not produce a report at all (as opposed to a report that says `failed`).
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The profile is not one of the ruleset.
    #[error("unknown profile `{0}`: use one of {1}")]
    UnknownProfile(String, String),
    /// The path is not a directory.
    #[error("`{0}` is not a directory")]
    NotADirectory(String),
    /// The manifest could not be read, so there is nothing to describe.
    #[error("shard.json could not be read as a manifest: run `check` to see why")]
    NoManifest,
    /// A provenance field has the wrong shape.
    #[error("{0}")]
    BadProvenance(String),
}

/// How to check.
#[derive(Debug, Clone)]
pub struct Options {
    /// The profile, `default` or `public-registry`.
    pub profile: String,
    /// Bounds for reading the package.
    pub limits: Limits,
    /// What the caller says about where the package came from; repeated in the report.
    pub provenance: Provenance,
}

impl Default for Options {
    fn default() -> Self {
        Self { profile: PROFILE_DEFAULT.to_owned(), limits: Limits::default(), provenance: Provenance::default() }
    }
}

/// What this result does not say. Part of every report.
pub fn limitations() -> Vec<String> {
    vec![
        "passed means the rules of this ruleset found nothing wrong in the files that were read. It does not mean the \
         shard is safe or free of vulnerabilities."
            .to_owned(),
        "The package is read, never run: build commands, scripts and executables are not executed or analysed."
            .to_owned(),
        "Permissions are what the manifest declares. Whether the operating system enforces them is reported by brok \
         when the shard is installed."
            .to_owned(),
    ]
}

/// A report with what was understood of the manifest.
#[derive(Debug)]
pub struct Analysis {
    /// The report.
    pub report: Report,
    /// The manifest, when it parsed (it may still have failed validation).
    pub manifest: Option<brok_sdk::ShardManifest>,
    /// The Pocket Contexts that compiled, for the SBOM.
    pub pockets: Vec<pockets::Summary>,
}

/// Checks the package in `root` with `options`.
pub fn check(root: &Path, options: &Options) -> Result<Report, CheckError> {
    analyze(root, options).map(|analysis| analysis.report)
}

/// Checks the package in `root` and keeps the manifest, for outputs that describe the package (the SBOM).
pub fn analyze(root: &Path, options: &Options) -> Result<Analysis, CheckError> {
    let ruleset = ruleset::baseline();
    let rules = ruleset.rules_of(&options.profile).ok_or_else(|| {
        CheckError::UnknownProfile(
            options.profile.clone(),
            ruleset.profiles.keys().cloned().collect::<Vec<_>>().join(", "),
        )
    })?;
    options.provenance.validate().map_err(CheckError::BadProvenance)?;
    if !root.is_dir() {
        return Err(CheckError::NotADirectory(root.display().to_string()));
    }
    let mut out = Outcomes::new(rules);
    let inventory = Inventory::read(root, &options.limits);
    checks::package(&inventory, &mut out);

    let loaded = checks::load_manifest(root, &inventory, &mut out);
    let mut pockets = Vec::new();
    match &loaded.manifest {
        Some(manifest) => {
            checks::consistency(manifest, &inventory, &mut out);
            checks::permissions(manifest, &loaded.secrets, &mut out);
            checks::metadata(manifest, &mut out);
            if manifest.contexts.is_empty() || inventory.complete {
                pockets = pockets::check_shard(root, &manifest.contexts, &mut out);
            } else {
                for id in pockets::RULES {
                    out.not_run(id, "the package listing is incomplete");
                }
            }
        }
        None => {
            for id in pockets::RULES {
                out.not_run(id, "shard.json could not be read as a manifest");
            }
            let why = "shard.json could not be read as a manifest";
            for id in [
                "entrypoint.available",
                "entrypoint.in-package",
                "build.shell",
                "skills.directory",
                "platform.targets",
                "perm.unused",
                "perm.fs-write-root",
                "perm.process-shell",
                "perm.subscribe-all",
                "perm.rationale",
                "meta.description",
                "meta.license",
                "meta.repository",
                "meta.brok",
            ] {
                out.not_run(id, why);
            }
        }
    }

    // The tree digest, when the package is a tree that can be hashed.
    let hashable = inventory.complete
        && inventory.problems.is_empty()
        && inventory.items.iter().all(|i| matches!(i.kind, inventory::ItemKind::File(_) | inventory::ItemKind::Dir));
    let digest = if hashable {
        match treehash::hash_dir(root, &options.limits) {
            Ok(digest) => Some(digest),
            Err(e) => {
                out.error("pkg.limits", format!("The package could not be hashed: {e}."));
                None
            }
        }
    } else {
        None
    };

    let findings = out.into_findings();
    let verdict = Verdict::of(findings.iter().map(|f| f.status));
    let manifest = loaded.manifest.as_ref();
    let report = Report {
        schema_version: model::SCHEMA_VERSION.to_owned(),
        checker: Checker { name: CHECKER_NAME.to_owned(), version: CHECKER_VERSION.to_owned() },
        ruleset: RulesetRef {
            id: ruleset.id.clone(),
            version: ruleset.version.clone(),
            profile: options.profile.clone(),
        },
        subject: Subject {
            kind: SubjectKind::Shard,
            name: manifest.map(|m| m.name.clone()),
            version: loaded.version.clone(),
            tree_digest: digest.as_ref().map(|d| d.to_string()),
            files: digest.as_ref().map(treehash::TreeDigest::files),
        },
        provenance: Some(options.provenance.clone()).filter(|p| !p.is_empty()),
        verdict,
        findings,
        limitations: limitations(),
    };
    Ok(Analysis { report, manifest: loaded.manifest, pockets })
}
