//! Turns what each tool prints into the common shape: a stable rule id, a severity, a message, a place. A parser never
//! decides pass or fail from what is missing: output it cannot read is an error of the control, not an empty list.

use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::model::Severity;

/// One finding of a tool, normalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The tool's own id of the rule (`needless_return`, `E501`, `RUSTSEC-2024-0001`).
    pub rule: String,
    /// Mapped from the tool's severity.
    pub severity: Severity,
    /// What the tool said (never a secret value).
    pub message: String,
    /// Relative to the package root.
    pub location: Option<String>,
    /// Line, from 1.
    pub line: Option<u32>,
}

/// The parsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parser {
    /// `cargo ... --message-format=json`.
    CargoMessages,
    /// `cargo audit --json`.
    CargoAudit,
    /// `tsc --pretty false`.
    Tsc,
    /// `eslint -f json`.
    Eslint,
    /// `npm audit --json`.
    NpmAudit,
    /// `ruff check --output-format json`.
    Ruff,
    /// `bandit -f json`.
    Bandit,
    /// `pip-audit -f json`.
    PipAudit,
    /// `gitleaks ... --report-format json`.
    Gitleaks,
    /// Only the exit status says anything (tests).
    ExitOnly,
}

/// Why the output could not be read.
pub type ParseError = String;

fn json(bytes: &[u8]) -> Result<Value, ParseError> {
    serde_json::from_slice(bytes).map_err(|e| format!("the tool's output is not the JSON that was expected ({e})"))
}

/// The path with `/` separators and no Windows verbatim prefix.
fn slashes(path: &str) -> String {
    let path = path.replace('\\', "/");
    path.strip_prefix("//?/").map_or(path.clone(), str::to_owned)
}

/// The path relative to `root`, or `None` when it is outside it (a dependency, a system file) or not a path. Written
/// on strings, so that it behaves the same on every platform.
fn relative(path: &str, root: &Path) -> Option<String> {
    let path = slashes(path.trim_start_matches("file://"));
    let absolute = path.starts_with('/') || path.as_bytes().get(1) == Some(&b':');
    let rel = if absolute {
        let mut roots = vec![slashes(&root.to_string_lossy())];
        if let Ok(real) = root.canonicalize() {
            roots.push(slashes(&real.to_string_lossy()));
        }
        roots.iter().find_map(|r| path.strip_prefix(&format!("{}/", r.trim_end_matches('/'))))?.to_owned()
    } else {
        path
    };
    let text = rel.trim_start_matches("./").to_owned();
    (!text.is_empty() && !text.starts_with("../") && !text.contains("/../")).then_some(text)
}

fn line(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n >= 1)
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().trim().to_owned()
}

/// Parses `output` of a control with `parser`, in a package at `root`. `exit` is the tool's exit code.
pub fn parse(parser: Parser, output: &[u8], root: &Path) -> Result<Vec<Found>, ParseError> {
    match parser {
        Parser::ExitOnly => Ok(Vec::new()),
        Parser::CargoMessages => Ok(cargo_messages(output, root)),
        Parser::CargoAudit => cargo_audit(&json(output)?),
        Parser::Tsc => Ok(tsc(&String::from_utf8_lossy(output), root)),
        Parser::Eslint => eslint(&json(output)?, root),
        Parser::NpmAudit => npm_audit(&json(output)?),
        Parser::Ruff => ruff(&json(output)?, root),
        Parser::Bandit => bandit(&json(output)?, root),
        Parser::PipAudit => pip_audit(&json(output)?),
        Parser::Gitleaks => gitleaks(&json(output)?, root),
    }
}

fn cargo_messages(output: &[u8], root: &Path) -> Vec<Found> {
    let mut found = Vec::new();
    for raw in String::from_utf8_lossy(output).lines() {
        let Ok(value) = serde_json::from_str::<Value>(raw) else { continue };
        if value["reason"] != "compiler-message" {
            continue;
        }
        let message = &value["message"];
        let level = message["level"].as_str().unwrap_or_default();
        let severity = match level {
            "error" => Severity::High,
            "warning" => Severity::Medium,
            _ => continue,
        };
        let summary = text(&message["message"]);
        if summary.starts_with("aborting due to") || summary.ends_with(" emitted") || summary.is_empty() {
            continue;
        }
        let code = message["code"]["code"].as_str().map(|c| c.replace("::", "."));
        let span = message["spans"].as_array().into_iter().flatten().find(|s| s["is_primary"] == true);
        let location = span.and_then(|s| relative(s["file_name"].as_str().unwrap_or_default(), root));
        // A diagnostic of a dependency (a path outside the package) is not about this package.
        if span.is_some() && location.is_none() {
            continue;
        }
        found.push(Found {
            rule: code.unwrap_or_else(|| if level == "error" { "error".to_owned() } else { "warning".to_owned() }),
            severity,
            message: summary,
            line: span.and_then(|s| line(&s["line_start"])),
            location,
        });
    }
    found
}

fn cvss_severity(score: f64) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        _ => Severity::Low,
    }
}

fn cargo_audit(value: &Value) -> Result<Vec<Found>, ParseError> {
    if !value["vulnerabilities"].is_object() {
        return Err("the cargo-audit output has no `vulnerabilities`".into());
    }
    let mut found = Vec::new();
    for v in value["vulnerabilities"]["list"].as_array().into_iter().flatten() {
        let advisory = &v["advisory"];
        // The CVSS vector's score is not in the JSON; an advisory without a score is high, as a known vulnerability.
        let severity = advisory["cvss"].as_f64().map_or(Severity::High, cvss_severity);
        found.push(Found {
            rule: text(&advisory["id"]),
            severity,
            message: format!(
                "{} {}: {}",
                text(&v["package"]["name"]),
                text(&v["package"]["version"]),
                text(&advisory["title"])
            ),
            location: Some("Cargo.lock".into()),
            line: None,
        });
    }
    for (kind, list) in value["warnings"].as_object().into_iter().flatten() {
        for w in list.as_array().into_iter().flatten() {
            let id = w["advisory"]["id"].as_str().map_or_else(|| kind.clone(), str::to_owned);
            found.push(Found {
                rule: id,
                severity: Severity::Low,
                message: format!("{} {} is {kind}", text(&w["package"]["name"]), text(&w["package"]["version"])),
                location: Some("Cargo.lock".into()),
                line: None,
            });
        }
    }
    Ok(found)
}

fn tsc(output: &str, root: &Path) -> Vec<Found> {
    let re = Regex::new(r"^(.+?)\((\d+),\d+\): (error|warning) (TS\d+): (.*)$").expect("valid");
    output
        .lines()
        .filter_map(|l| re.captures(l.trim_end()))
        .map(|c| Found {
            rule: c[4].to_owned(),
            severity: if &c[3] == "error" { Severity::Medium } else { Severity::Low },
            message: c[5].to_owned(),
            location: relative(&c[1], root),
            line: c[2].parse().ok().filter(|n| *n >= 1),
        })
        .collect()
}

fn eslint(value: &Value, root: &Path) -> Result<Vec<Found>, ParseError> {
    let files = value.as_array().ok_or("the ESLint output is not a list of files")?;
    let mut found = Vec::new();
    for file in files {
        let location = relative(file["filePath"].as_str().unwrap_or_default(), root);
        for m in file["messages"].as_array().into_iter().flatten() {
            found.push(Found {
                rule: m["ruleId"].as_str().unwrap_or("parse-error").to_owned(),
                severity: if m["severity"] == 2 { Severity::Medium } else { Severity::Low },
                message: text(&m["message"]),
                location: location.clone(),
                line: line(&m["line"]),
            });
        }
    }
    Ok(found)
}

fn npm_severity(word: &str) -> Severity {
    match word {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "moderate" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn npm_audit(value: &Value) -> Result<Vec<Found>, ParseError> {
    if let Some(error) = value.get("error") {
        return Err(format!("npm audit could not run: {}", text(&error["summary"])));
    }
    let vulns = value["vulnerabilities"].as_object().ok_or("the npm audit output has no `vulnerabilities`")?;
    let mut found = Vec::new();
    for (name, v) in vulns {
        let via: Vec<&Value> = v["via"].as_array().into_iter().flatten().filter(|x| x.is_object()).collect();
        if via.is_empty() {
            // Vulnerable because of a dependency; the advisory is listed under that dependency.
            continue;
        }
        for advisory in via {
            let id = advisory["url"]
                .as_str()
                .and_then(|u| u.rsplit('/').next())
                .map(str::to_owned)
                .or_else(|| advisory["source"].as_u64().map(|n| n.to_string()))
                .unwrap_or_else(|| name.clone());
            found.push(Found {
                rule: id,
                severity: npm_severity(advisory["severity"].as_str().unwrap_or("")),
                message: format!("{name}: {}", text(&advisory["title"])),
                location: Some("package.json".into()),
                line: None,
            });
        }
    }
    Ok(found)
}

fn ruff(value: &Value, root: &Path) -> Result<Vec<Found>, ParseError> {
    let list = value.as_array().ok_or("the Ruff output is not a list")?;
    Ok(list
        .iter()
        .map(|r| Found {
            rule: r["code"].as_str().unwrap_or("syntax-error").to_owned(),
            severity: if r["code"].as_str().is_some_and(|c| c.starts_with('F') || c.starts_with('S')) {
                Severity::Medium
            } else {
                Severity::Low
            },
            message: text(&r["message"]),
            location: r["filename"].as_str().and_then(|f| relative(f, root)),
            line: line(&r["location"]["row"]),
        })
        .collect())
}

fn bandit(value: &Value, root: &Path) -> Result<Vec<Found>, ParseError> {
    let list = value["results"].as_array().ok_or("the Bandit output has no `results`")?;
    Ok(list
        .iter()
        .map(|r| Found {
            rule: text(&r["test_id"]),
            severity: match r["issue_severity"].as_str().unwrap_or("") {
                "HIGH" => Severity::High,
                "MEDIUM" => Severity::Medium,
                _ => Severity::Low,
            },
            message: text(&r["issue_text"]),
            location: r["filename"].as_str().and_then(|f| relative(f, root)),
            line: line(&r["line_number"]),
        })
        .collect())
}

fn pip_audit(value: &Value) -> Result<Vec<Found>, ParseError> {
    let deps = value["dependencies"].as_array().ok_or("the pip-audit output has no `dependencies`")?;
    let mut found = Vec::new();
    for dep in deps {
        for v in dep["vulns"].as_array().into_iter().flatten() {
            found.push(Found {
                rule: text(&v["id"]),
                severity: Severity::High,
                message: format!("{} {} is affected", text(&dep["name"]), text(&dep["version"])),
                location: Some("requirements.txt".into()),
                line: None,
            });
        }
    }
    Ok(found)
}

fn gitleaks(value: &Value, root: &Path) -> Result<Vec<Found>, ParseError> {
    let list = value.as_array().ok_or("the Gitleaks report is not a list")?;
    Ok(list
        .iter()
        .map(|r| Found {
            rule: text(&r["RuleID"]),
            severity: Severity::High,
            // Only the rule's description: the matched text and the secret are never copied into a report.
            message: format!("A secret was found ({}).", text(&r["Description"])),
            location: r["File"].as_str().and_then(|f| relative(f, root)),
            line: line(&r["StartLine"]),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        Path::new("/work/pkg")
    }

    #[test]
    fn cargo_messages_keep_the_packages_diagnostics_only() {
        let lines = [
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"this returns","code":{"code":"clippy::needless_return"},"spans":[{"is_primary":true,"file_name":"src/main.rs","line_start":7}]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"unused","code":{"code":"dead_code"},"spans":[{"is_primary":true,"file_name":"/home/u/.cargo/registry/src/x/lib.rs","line_start":1}]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"error","message":"aborting due to 1 previous error","code":null,"spans":[]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"2 warnings emitted","code":null,"spans":[]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"note","message":"x","code":null,"spans":[]}}"#,
            r#"{"reason":"build-finished","success":false}"#,
            "not json",
        ]
        .join("\n");
        let found = cargo_messages(lines.as_bytes(), root());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "clippy.needless_return");
        assert_eq!(found[0].location.as_deref(), Some("src/main.rs"));
        assert_eq!(found[0].line, Some(7));
    }

    #[test]
    fn cargo_audit_vulnerabilities_and_warnings() {
        let v: Value = serde_json::from_str(
            r#"{"vulnerabilities":{"found":true,"count":1,"list":[{"advisory":{"id":"RUSTSEC-2024-0001","title":"Bad","cvss":9.8},"package":{"name":"x","version":"1.0.0"}}]},
                "warnings":{"unmaintained":[{"advisory":{"id":"RUSTSEC-2024-0002"},"package":{"name":"y","version":"0.1.0"}}],"yanked":[{"package":{"name":"z","version":"2.0.0"}}]}}"#,
        )
        .unwrap();
        let found = cargo_audit(&v).unwrap();
        assert_eq!(found.len(), 3);
        assert_eq!((found[0].rule.as_str(), found[0].severity), ("RUSTSEC-2024-0001", Severity::Critical));
        assert_eq!(found[1].severity, Severity::Low);
        assert_eq!(found[2].rule, "yanked");
        assert!(cargo_audit(&serde_json::json!({})).is_err());
    }

    #[test]
    fn tsc_lines() {
        let out = "src/a.ts(3,5): error TS2304: Cannot find name 'x'.\nnoise\n/work/pkg/src/b.ts(10,1): error TS1005: ';' expected.\n";
        let found = tsc(out, root());
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].rule.as_str(), found[0].line), ("TS2304", Some(3)));
        assert_eq!(found[1].location.as_deref(), Some("src/b.ts"));
    }

    #[test]
    fn eslint_and_a_parse_error() {
        let v: Value = serde_json::from_str(
            r#"[{"filePath":"/work/pkg/src/a.ts","messages":[{"ruleId":"no-unused-vars","severity":2,"message":"unused","line":2},{"ruleId":null,"severity":2,"message":"Parsing error","line":1}]}]"#,
        )
        .unwrap();
        let found = eslint(&v, root()).unwrap();
        assert_eq!(found[0].rule, "no-unused-vars");
        assert_eq!(found[1].rule, "parse-error");
        assert!(eslint(&serde_json::json!({}), root()).is_err());
    }

    #[test]
    fn npm_audit_advisories() {
        let v: Value = serde_json::from_str(
            r#"{"vulnerabilities":{"lodash":{"name":"lodash","severity":"high","via":[{"source":1,"name":"lodash","title":"Prototype Pollution","url":"https://github.com/advisories/GHSA-aaaa-bbbb-cccc","severity":"high"}]},"app":{"name":"app","severity":"high","via":["lodash"]}}}"#,
        )
        .unwrap();
        let found = npm_audit(&v).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].rule.as_str(), found[0].severity), ("GHSA-aaaa-bbbb-cccc", Severity::High));
        assert!(npm_audit(&serde_json::json!({"error":{"summary":"no lockfile"}})).is_err());
    }

    #[test]
    fn ruff_bandit_pip_audit_gitleaks() {
        let r: Value = serde_json::from_str(r#"[{"code":"E501","message":"long","filename":"/work/pkg/a.py","location":{"row":4}},{"code":"F401","message":"unused import","filename":"/work/pkg/a.py","location":{"row":1}}]"#).unwrap();
        let found = ruff(&r, root()).unwrap();
        assert_eq!((found[0].rule.as_str(), found[0].severity), ("E501", Severity::Low));
        assert_eq!(found[1].severity, Severity::Medium);
        let b: Value = serde_json::from_str(r#"{"results":[{"test_id":"B602","issue_severity":"HIGH","issue_text":"shell=True","filename":"a.py","line_number":3}]}"#).unwrap();
        assert_eq!(bandit(&b, root()).unwrap()[0].severity, Severity::High);
        let p: Value = serde_json::from_str(r#"{"dependencies":[{"name":"x","version":"1.0","vulns":[{"id":"GHSA-1"}]},{"name":"y","version":"2.0","vulns":[]}]}"#).unwrap();
        assert_eq!(pip_audit(&p).unwrap().len(), 1);
        // A secret is never copied: only the description of the rule.
        let g: Value = serde_json::from_str(r#"[{"RuleID":"aws-access-token","Description":"AWS Access Key","File":"/work/pkg/.env","StartLine":2,"Secret":"AKIAREALLOOKINGKEY","Match":"key=AKIAREALLOOKINGKEY"}]"#).unwrap();
        let found = gitleaks(&g, root()).unwrap();
        assert!(!found[0].message.contains("AKIA") && found[0].location.as_deref() == Some(".env"));
    }

    #[test]
    fn locations_outside_the_package_are_dropped() {
        assert_eq!(relative("/etc/passwd", root()), None);
        assert_eq!(relative("../x", root()), None);
        assert_eq!(relative("./src/a.rs", root()).as_deref(), Some("src/a.rs"));
        assert_eq!(relative("/work/pkg/src/a.rs", root()).as_deref(), Some("src/a.rs"));
    }
}
