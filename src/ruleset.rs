//! The public baseline ruleset, read from `rulesets/baseline.json` (embedded at build time).
//!
//! The file is the source of truth for rule ids, severities, rationales and which profile a rule belongs to. Its
//! `version` changes whenever a rule is added, removed or changed in what it accepts, so a result names the ruleset it
//! came from and stays reproducible.

use std::sync::OnceLock;

use serde::Deserialize;

use crate::model::Severity;

const BASELINE: &str = include_str!("../rulesets/baseline.json");
const SKILLS: &str = include_str!("../rulesets/skills.json");
const ADAPTERS: &str = include_str!("../rulesets/adapters.json");

/// How a rule decides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Reads structure: the same facts always give the same answer, and a pass is exact.
    #[default]
    Deterministic,
    /// Scans natural language with patterns: it can miss reworded text and match benign text, so a pass means only
    /// that no configured pattern matched.
    Heuristic,
}

/// One rule of the ruleset.
#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    /// Stable id, for example `pkg.symlink`.
    pub id: String,
    /// What a pass means, in one line.
    pub title: String,
    /// How serious a failure is.
    pub severity: Severity,
    /// Whether the rule is exact or a heuristic.
    #[serde(default)]
    pub kind: RuleKind,
    /// The profiles that include the rule.
    pub profiles: Vec<String>,
    /// The ruleset version that introduced it.
    pub since: String,
    /// Why the rule exists.
    pub rationale: String,
    /// What to do about a failure.
    pub remediation: String,
}

/// A versioned set of rules.
#[derive(Debug, Clone, Deserialize)]
pub struct Ruleset {
    /// Id of the ruleset.
    pub id: String,
    /// Its SemVer version.
    pub version: String,
    /// What it is.
    pub description: String,
    /// Profile names and what each is for.
    pub profiles: std::collections::BTreeMap<String, String>,
    /// The rules, in the order reports list them.
    pub rules: Vec<Rule>,
}

impl Ruleset {
    /// The rules of a profile, in ruleset order. `None` when the profile does not exist.
    pub fn rules_of(&self, profile: &str) -> Option<Vec<&Rule>> {
        self.profiles
            .contains_key(profile)
            .then(|| self.rules.iter().filter(|rule| rule.profiles.iter().any(|p| p == profile)).collect())
    }

    /// Looks a rule up by id.
    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.id == id)
    }
}

/// The baseline ruleset for shards.
pub fn baseline() -> &'static Ruleset {
    static BASELINE_RULESET: OnceLock<Ruleset> = OnceLock::new();
    BASELINE_RULESET.get_or_init(|| serde_json::from_str(BASELINE).expect("rulesets/baseline.json is valid"))
}

/// The baseline ruleset for skills.
pub fn skills() -> &'static Ruleset {
    static SKILLS_RULESET: OnceLock<Ruleset> = OnceLock::new();
    SKILLS_RULESET.get_or_init(|| serde_json::from_str(SKILLS).expect("rulesets/skills.json is valid"))
}

/// The ruleset of the language adapters (Rust, TypeScript, Python).
pub fn adapters() -> &'static Ruleset {
    static ADAPTERS_RULESET: OnceLock<Ruleset> = OnceLock::new();
    ADAPTERS_RULESET.get_or_init(|| serde_json::from_str(ADAPTERS).expect("rulesets/adapters.json is valid"))
}

/// A ruleset by its id.
pub fn by_id(id: &str) -> Option<&'static Ruleset> {
    [baseline(), skills(), adapters()].into_iter().find(|set| set.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rulesets_are_consistent() {
        for ruleset in [baseline(), skills(), adapters()] {
            consistent(ruleset);
        }
        assert_eq!(baseline().id, "brokspace-baseline");
        assert_eq!(skills().id, "brokspace-skills");
        assert!(by_id("brokspace-skills").is_some() && by_id("nope").is_none());
        // Heuristic rules are named as such in their id, and only skills have them.
        for rule in &skills().rules {
            assert_eq!(rule.kind == RuleKind::Heuristic, rule.id.starts_with("skill.heuristic."), "{}", rule.id);
        }
        assert!(baseline().rules.iter().all(|rule| rule.kind == RuleKind::Deterministic));
    }

    fn consistent(ruleset: &Ruleset) {
        semver::Version::parse(&ruleset.version).unwrap();
        let mut ids = std::collections::BTreeSet::new();
        for rule in &ruleset.rules {
            assert!(ids.insert(&rule.id), "duplicate rule id {}", rule.id);
            assert!(rule.id.chars().all(|c| c.is_ascii_lowercase() || c == '.' || c == '-'), "{}", rule.id);
            assert!(!rule.profiles.is_empty());
            for profile in &rule.profiles {
                assert!(ruleset.profiles.contains_key(profile), "{} names unknown profile {profile}", rule.id);
            }
            assert!(semver::Version::parse(&rule.since).unwrap() <= semver::Version::parse(&ruleset.version).unwrap());
            assert!(!rule.rationale.is_empty() && !rule.remediation.is_empty());
        }
        // The default profile is contained in the public registry one.
        for (base, registry) in [
            ("default", "public-registry"),
            ("rust", "rust-public-registry"),
            ("typescript", "typescript-public-registry"),
            ("python", "python-public-registry"),
        ] {
            let (Some(base), Some(registry)) = (ruleset.rules_of(base), ruleset.rules_of(registry)) else { continue };
            assert!(base.iter().all(|rule| registry.iter().any(|r| r.id == rule.id)));
            assert!(registry.len() > base.len());
        }
    }
}
