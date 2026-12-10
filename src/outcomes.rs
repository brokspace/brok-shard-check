//! Collects what the rules found and turns it into findings in ruleset order.

use std::collections::BTreeMap;

use crate::model::{Finding, Status};
use crate::ruleset::{Rule, RuleKind};

/// Findings of a report stay under 500 (what the Hub accepts): each rule may list at most `MAX_FINDINGS` divided by the
/// number of rules of the profile; the rest of its problems are counted in one final finding.
const MAX_FINDINGS: usize = 480;
/// The longest message and location of a finding, so a report fits the limits of its consumers.
const MAX_MESSAGE: usize = 1000;
const MAX_LOCATION: usize = 300;

#[derive(Default)]
struct One {
    problems: Vec<(Option<String>, Option<u32>, String)>,
    not_run: Option<String>,
    not_applicable: Option<String>,
    error: Option<String>,
}

/// Records the outcome of each rule of a profile.
pub struct Outcomes<'r> {
    rules: Vec<&'r Rule>,
    by_rule: BTreeMap<&'r str, One>,
}

impl<'r> Outcomes<'r> {
    /// For the rules of one profile.
    pub fn new(rules: Vec<&'r Rule>) -> Self {
        Self { rules, by_rule: BTreeMap::new() }
    }

    /// Whether the profile has the rule (a rule outside the profile is not evaluated and not reported).
    pub fn has(&self, id: &str) -> bool {
        self.rules.iter().any(|rule| rule.id == id)
    }

    fn entry(&mut self, id: &str) -> Option<&mut One> {
        let rule = self.rules.iter().find(|rule| rule.id == id)?;
        Some(self.by_rule.entry(rule.id.as_str()).or_default())
    }

    /// The rule found a problem.
    pub fn fail(&mut self, id: &str, location: Option<&str>, message: impl Into<String>) {
        self.fail_at(id, location, None, message);
    }

    /// The rule found a problem on a line of a text file.
    pub fn fail_at(&mut self, id: &str, location: Option<&str>, line: Option<u32>, message: impl Into<String>) {
        if let Some(one) = self.entry(id) {
            one.problems.push((location.map(str::to_owned), line, message.into()));
        }
    }

    /// The rule could not run, for this reason.
    pub fn not_run(&mut self, id: &str, reason: impl Into<String>) {
        if let Some(one) = self.entry(id) {
            one.not_run.get_or_insert_with(|| reason.into());
        }
    }

    /// The rule does not apply to this package, for this reason.
    pub fn not_applicable(&mut self, id: &str, reason: impl Into<String>) {
        if let Some(one) = self.entry(id) {
            one.not_applicable.get_or_insert_with(|| reason.into());
        }
    }

    /// The rule tried and could not finish.
    pub fn error(&mut self, id: &str, message: impl Into<String>) {
        if let Some(one) = self.entry(id) {
            one.error.get_or_insert_with(|| message.into());
        }
    }

    /// The findings, rule by rule in ruleset order.
    pub fn into_findings(self) -> Vec<Finding> {
        let per_rule = (MAX_FINDINGS / self.rules.len().max(1)).max(1);
        let mut findings = Vec::new();
        for rule in &self.rules {
            let one = self.by_rule.get(rule.id.as_str());
            let make = |status, message: String, location: Option<String>, line: Option<u32>| Finding {
                rule_id: rule.id.clone(),
                severity: rule.severity,
                status,
                message: clip(message, MAX_MESSAGE),
                location: location.map(|l| clip(l, MAX_LOCATION)),
                line,
                heuristic: rule.kind == RuleKind::Heuristic,
            };
            let Some(one) = one else {
                findings.push(make(Status::Passed, rule.title.clone(), None, None));
                continue;
            };
            if !one.problems.is_empty() {
                let mut problems = one.problems.clone();
                problems.sort();
                problems.dedup();
                let total = problems.len();
                for (location, line, message) in problems.into_iter().take(per_rule) {
                    findings.push(make(Status::Failed, format!("{message} {}", rule.remediation), location, line));
                }
                if total > per_rule {
                    findings.push(make(
                        Status::Failed,
                        format!("{} more problems of this kind are not listed", total - per_rule),
                        None,
                        None,
                    ));
                }
            } else if let Some(message) = &one.error {
                findings.push(make(Status::Error, message.clone(), None, None));
            } else if let Some(reason) = &one.not_run {
                findings.push(make(Status::NotRun, reason.clone(), None, None));
            } else if let Some(reason) = &one.not_applicable {
                findings.push(make(Status::NotApplicable, reason.clone(), None, None));
            } else {
                findings.push(make(Status::Passed, rule.title.clone(), None, None));
            }
        }
        findings
    }
}

/// Cuts `text` to at most `max` characters, ending in an ellipsis when it was cut.
fn clip(text: String, max: usize) -> String {
    if text.chars().count() <= max {
        return text;
    }
    let mut clipped: String = text.chars().take(max - 1).collect();
    clipped.push('\u{2026}');
    clipped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_text_is_cut_with_an_ellipsis() {
        assert_eq!(clip("abc".into(), 3), "abc");
        let clipped = clip("é".repeat(10), 4);
        assert_eq!(clipped.chars().count(), 4);
        assert!(clipped.ends_with('\u{2026}'));
    }
}
