//! The JSON report, for the Hub and for tools. Its schema is `schema/report.v1.schema.json`; the rules for changing it
//! are in `docs/report-schema.md`.

use crate::model::Report;

/// The JSON Schema of the report (the same file that is published in the repository).
pub const SCHEMA: &str = include_str!("../schema/report.v1.schema.json");

/// The report as pretty JSON with a trailing newline. Field order is fixed, so equal reports give equal bytes.
pub fn render(report: &Report) -> String {
    let mut json = serde_json::to_string_pretty(report).expect("a report is always serializable");
    json.push('\n');
    json
}
