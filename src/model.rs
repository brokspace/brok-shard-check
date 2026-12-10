//! The result model: what a check says, in terms that cannot be read as stronger than what ran.

use serde::{Deserialize, Serialize};

/// What happened to one control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The control ran and found nothing wrong. Never stronger than that: see the limits in the report.
    Passed,
    /// The control ran and found a problem.
    Failed,
    /// The control did not run: a tool is missing, or something it depends on failed.
    NotRun,
    /// The control does not apply to this package.
    NotApplicable,
    /// The control tried to run and could not finish.
    Error,
}

impl Status {
    /// The word used in reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::NotRun => "not_run",
            Self::NotApplicable => "not_applicable",
            Self::Error => "error",
        }
    }
}

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Minor.
    Low,
    /// Should be fixed before publishing.
    Medium,
    /// Serious.
    High,
    /// Makes the package unusable or unsafe to read.
    Critical,
}

impl Severity {
    /// The word used in reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// The outcome of one rule: a pass or not-applicable per rule, one entry per problem for a failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Stable id of the rule, for example `pkg.symlink`.
    pub rule_id: String,
    /// Severity of the rule.
    pub severity: Severity,
    /// What happened.
    pub status: Status,
    /// What was found and, for a failure, what to do. Never contains a local path outside the package.
    pub message: String,
    /// Where, relative to the package root (`shard.json`, `skills/a/SKILL.md`), when it is somewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// The line in `location`, counted from 1, when the finding is about a line of a text file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Whether the rule is a heuristic: a `passed` of it means no configured pattern matched, and a `failed` may be a
    /// false alarm.
    #[serde(default, skip_serializing_if = "is_false")]
    pub heuristic: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The overall result. Only `Passed` means every control of the profile ran and passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every control that applies ran and passed.
    Passed,
    /// At least one control failed.
    Failed,
    /// No control failed, but at least one could not finish.
    Error,
    /// No control failed or errored, but at least one did not run.
    NotRun,
}

impl Verdict {
    /// The word used in reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Error => "error",
            Self::NotRun => "not_run",
        }
    }

    /// The overall verdict of a set of control statuses. Every control of a profile is mandatory: a `failed`,
    /// `error` or `not_run` one can never produce `Passed`, and the worst of them wins (failed, then error, then
    /// not run).
    pub fn of(statuses: impl IntoIterator<Item = Status>) -> Self {
        let mut verdict = Self::Passed;
        for status in statuses {
            match status {
                Status::Failed => return Self::Failed,
                Status::Error => verdict = Self::Error,
                Status::NotRun if verdict == Self::Passed => verdict = Self::NotRun,
                _ => {}
            }
        }
        verdict
    }
}

/// The tool that produced a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Checker {
    /// `brok-shard-check`.
    pub name: String,
    /// Its SemVer version.
    pub version: String,
}

/// The ruleset a report was produced with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesetRef {
    /// Id of the ruleset, for example `brokspace-baseline`.
    pub id: String,
    /// Its SemVer version.
    pub version: String,
    /// The profile that selected the rules: `default` or `public-registry`.
    pub profile: String,
}

/// What a report is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// A shard: a directory with a `shard.json`.
    Shard,
    /// A skill: a directory with a `SKILL.md`.
    Skill,
}

/// What was checked, without anything that depends on where it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subject {
    /// What kind of package was checked.
    pub kind: SubjectKind,
    /// The `name` of the manifest, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The `version` of the manifest, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The canonical tree digest of the package (`tree-v1:sha256:...`), when the package could be hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_digest: Option<String>,
    /// Number of files hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<usize>,
}

/// What the caller says about the package: the facts an attestation binds the result to. The checker does not verify
/// them (it reads a directory, not the repository or the registry); it checks their shape and repeats them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    /// Digest of the published artifact, `sha256:<64 hex>`: not the tree digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
    /// `owner/name` of the source repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// The commit the package was built from, as 40 or 64 hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The release tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl Provenance {
    /// Whether nothing is set.
    pub fn is_empty(&self) -> bool {
        self.artifact_digest.is_none() && self.repository.is_none() && self.commit.is_none() && self.tag.is_none()
    }

    /// Checks the shape of each field.
    pub fn validate(&self) -> Result<(), String> {
        let hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if let Some(digest) = &self.artifact_digest
            && !digest.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && hex(h))
        {
            return Err(format!("artifact digest `{digest}` must be `sha256:` and 64 lowercase hex characters"));
        }
        if let Some(repository) = &self.repository {
            let ok = repository.split_once('/').is_some_and(|(owner, name)| {
                let part = |p: &str| {
                    !p.is_empty()
                        && p.len() <= 100
                        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                };
                part(owner) && part(name) && !name.contains('/')
            });
            if !ok {
                return Err(format!("repository `{repository}` must be `owner/name`"));
            }
        }
        if let Some(commit) = &self.commit
            && !((commit.len() == 40 || commit.len() == 64) && hex(commit))
        {
            return Err(format!("commit `{commit}` must be 40 or 64 lowercase hex characters"));
        }
        if let Some(tag) = &self.tag
            && (tag.is_empty() || tag.len() > 200 || tag.chars().any(char::is_control))
        {
            return Err("tag must be 1 to 200 characters without control characters".to_owned());
        }
        Ok(())
    }
}

/// Version of the JSON report schema. See `docs/report-schema.md` for what may change in a minor version.
pub const SCHEMA_VERSION: &str = "1.0";

/// The result of checking a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// Version of the JSON schema this report follows (`MAJOR.MINOR`): see `docs/report-schema.md`.
    pub schema_version: String,
    /// The tool and its version.
    pub checker: Checker,
    /// The ruleset and profile.
    pub ruleset: RulesetRef,
    /// What was checked.
    pub subject: Subject,
    /// Where the package came from and what its published artifact is, when the caller said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// The overall result.
    pub verdict: Verdict,
    /// One entry per rule that passed or does not apply, one per problem for a rule that failed, in ruleset order.
    pub findings: Vec<Finding>,
    /// What this result does not say.
    pub limitations: Vec<String>,
}

impl Report {
    /// Findings of one status.
    pub fn with_status(&self, status: Status) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(move |f| f.status == status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mandatory_control_that_did_not_pass_never_gives_a_pass() {
        use Status::*;
        assert_eq!(Verdict::of([Passed, NotApplicable]), Verdict::Passed);
        assert_eq!(Verdict::of([Passed, NotRun]), Verdict::NotRun);
        assert_eq!(Verdict::of([Passed, Error, NotRun]), Verdict::Error);
        assert_eq!(Verdict::of([NotRun, Failed, Error]), Verdict::Failed);
        assert_eq!(Verdict::of([]), Verdict::Passed);
    }
}
