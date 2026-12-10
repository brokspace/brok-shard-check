//! SARIF 2.1.0 for GitHub Code Scanning.
//!
//! Only `failed` findings are results (that is what Code Scanning shows as alerts). Rules that did not finish (`error`,
//! `not_run`) are tool execution notifications, so they are not lost and `executionSuccessful` is honest. A result
//! always has a location, because Code Scanning needs one: the manifest, line 1, when a finding has none.

use serde_json::{Value, json};

use crate::model::{Report, Severity, Status, SubjectKind, Verdict};
use crate::ruleset::{self, RuleKind};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/brokspace/brok-shard-check";

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// `security-severity` for Code Scanning, which reads it as a CVSS-like score.
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.0",
        Severity::Low => "2.0",
        Severity::Info => "0.5",
    }
}

/// The report as a SARIF log.
pub fn to_value(report: &Report) -> Value {
    let rules =
        ruleset::by_id(&report.ruleset.id).and_then(|set| set.rules_of(&report.ruleset.profile)).unwrap_or_default();
    let rule_index = |id: &str| rules.iter().position(|rule| rule.id == id);

    let driver_rules: Vec<Value> = rules
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.id,
                "shortDescription": { "text": rule.title },
                "fullDescription": { "text": rule.rationale },
                "help": { "text": rule.remediation },
                "defaultConfiguration": { "level": level(rule.severity) },
                "properties": {
                    "tags": ["brokspace", "shard"],
                    "precision": if rule.kind == RuleKind::Heuristic { "low" } else { "high" },
                    "security-severity": security_severity(rule.severity),
                    "since": rule.since,
                },
            })
        })
        .collect();

    let default_file = if report.subject.kind == SubjectKind::Skill { "SKILL.md" } else { "shard.json" };
    let location = |path: Option<&str>, line: Option<u32>| {
        json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": path.unwrap_or(default_file), "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": line.unwrap_or(1) },
            }
        }])
    };

    let results: Vec<Value> = report
        .with_status(Status::Failed)
        .map(|f| {
            let mut result = json!({
                "ruleId": f.rule_id,
                "level": level(f.severity),
                "message": { "text": f.message },
                "locations": location(f.location.as_deref(), f.line),
            });
            if let Some(index) = rule_index(&f.rule_id) {
                result["ruleIndex"] = json!(index);
            }
            result
        })
        .collect();

    let notifications: Vec<Value> = report
        .findings
        .iter()
        .filter(|f| matches!(f.status, Status::Error | Status::NotRun))
        .map(|f| {
            json!({
                "descriptor": { "id": f.rule_id },
                "level": if f.status == Status::Error { "error" } else { "warning" },
                "message": { "text": format!("{}: {}", f.status.as_str(), f.message) },
            })
        })
        .collect();

    let mut properties = json!({
        "verdict": report.verdict.as_str(),
        "ruleset": { "id": report.ruleset.id, "version": report.ruleset.version, "profile": report.ruleset.profile },
        "limitations": report.limitations,
    });
    if let Some(digest) = &report.subject.tree_digest {
        properties["treeDigest"] = json!(digest);
    }
    if let Some(provenance) = &report.provenance {
        properties["provenance"] = serde_json::to_value(provenance).expect("provenance is serializable");
    }

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": report.checker.name,
                "version": report.checker.version,
                "semanticVersion": report.checker.version,
                "informationUri": INFORMATION_URI,
                "rules": driver_rules,
            } },
            "invocations": [{
                "executionSuccessful": report.verdict != Verdict::Error,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
            "properties": properties,
        }],
    })
}

/// The SARIF log as pretty JSON with a trailing newline.
pub fn render(report: &Report) -> String {
    let mut json = serde_json::to_string_pretty(&to_value(report)).expect("SARIF is always serializable");
    json.push('\n');
    json
}
