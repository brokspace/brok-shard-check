//! The human report for a terminal. Findings are sorted as the report holds them, so the output is reproducible.

use std::fmt::Write;

use crate::model::{Report, Status, SubjectKind};

/// Renders `report` as plain text.
pub fn render(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} | ruleset {} {} | profile {}",
        report.checker.name, report.checker.version, report.ruleset.id, report.ruleset.version, report.ruleset.profile
    );
    let subject = &report.subject;
    if subject.kind == SubjectKind::Skill {
        let _ = writeln!(out, "skill:   {}", subject.name.as_deref().unwrap_or("(no valid name)"));
    } else if subject.name.is_none() && subject.version.is_none() {
        let _ = writeln!(out, "package: manifest not readable");
    } else {
        let _ = writeln!(
            out,
            "package: {} {}",
            subject.name.as_deref().unwrap_or("(no valid name)"),
            subject.version.as_deref().unwrap_or("(no valid version)")
        );
    }
    if let Some(digest) = &subject.tree_digest {
        let _ = writeln!(out, "tree:    {digest} ({} files)", subject.files.unwrap_or(0));
    }
    for status in [Status::Failed, Status::Error, Status::NotRun] {
        for finding in report.with_status(status) {
            let place = match (&finding.location, finding.line) {
                (Some(location), Some(line)) => format!(" ({location}:{line})"),
                (Some(location), None) => format!(" ({location})"),
                _ => String::new(),
            };
            let heuristic = if finding.heuristic { " [heuristic]" } else { "" };
            let _ = writeln!(
                out,
                "\n{:<8} {:<8} {}{place}{heuristic}\n         {}",
                status.as_str(),
                finding.severity.as_str(),
                finding.rule_id,
                finding.message
            );
        }
    }
    let count = |status| report.with_status(status).count();
    let _ = writeln!(
        out,
        "\n{} passed, {} failed, {} error, {} not run, {} not applicable",
        count(Status::Passed),
        count(Status::Failed),
        count(Status::Error),
        count(Status::NotRun),
        count(Status::NotApplicable)
    );
    let _ = writeln!(out, "result: {}", report.verdict.as_str());
    let _ = writeln!(out, "\nWhat this result does not say:");
    for limit in &report.limitations {
        let _ = writeln!(out, "  - {limit}");
    }
    out
}
