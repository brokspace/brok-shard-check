//! Language adapters: Rust, TypeScript and Python (brokspace/brok#91). They orchestrate mature external tools and
//! normalize what the tools say into the checker's result model. The checker decides nothing the tools do not say.
//!
//! - A tool that is missing, not at its pinned version or not allowed to run makes its control `not_run`, never
//!   `passed` (a control with a pass the tool did not give would be a lie).
//! - A tool that runs code of the package (`cargo check` runs build scripts, tests run the tests, ESLint loads the
//!   package's configuration) runs only with `allow_execute`, meant for an isolated CI job, never on a Hub backend.
//! - Tools are started without a shell, from a pinned table, in a scrubbed environment (no tokens, no production
//!   secrets), with a time limit and an output limit.
//! - Findings get the id `<control>.<the tool's rule>`, so ids are stable as long as the tool's are.

pub mod parse;
pub mod run;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::model::{Checker, Finding, Report, RulesetRef, Severity, Status, Subject, SubjectKind, Verdict};
use crate::ruleset::{self, Rule};
use crate::treehash;
use crate::{CHECKER_NAME, CHECKER_VERSION, CheckError, Options};
use parse::{Found, Parser};
use run::{Tools, Unavailable};

/// The languages with an adapter. Java (SpotBugs) and Go (`govulncheck`) are follow-ups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// Cargo.
    Rust,
    /// npm and TypeScript.
    TypeScript,
    /// pip and friends.
    Python,
}

impl Language {
    /// The profile name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::Python => "python",
        }
    }

    /// The language of a profile name or flag value.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "rust" => Some(Self::Rust),
            "typescript" | "ts" | "javascript" | "js" => Some(Self::TypeScript),
            "python" | "py" => Some(Self::Python),
            _ => None,
        }
    }

    /// The language a directory is written in, from its project files. `Err` lists what was found when it is not
    /// exactly one.
    pub fn detect(root: &Path) -> Result<Self, String> {
        let has = |f: &str| root.join(f).is_file();
        let mut found = Vec::new();
        if has("Cargo.toml") {
            found.push(Self::Rust);
        }
        if has("package.json") {
            found.push(Self::TypeScript);
        }
        if has("pyproject.toml") || has("requirements.txt") || has("setup.py") {
            found.push(Self::Python);
        }
        match found.as_slice() {
            [one] => Ok(*one),
            [] => {
                Err("no Cargo.toml, package.json, pyproject.toml, requirements.txt or setup.py: no adapter applies"
                    .into())
            }
            many => Err(format!(
                "several languages ({}): choose one with --language",
                many.iter().map(|l| l.name()).collect::<Vec<_>>().join(", ")
            )),
        }
    }
}

/// How to run the adapters.
#[derive(Debug, Clone)]
pub struct AdapterOptions {
    /// Which adapter.
    pub language: Language,
    /// Also the controls the public registry asks (lockfiles, install-time scripts).
    pub public_registry: bool,
    /// Run the tools that run the package's code (build scripts, tests, lint configuration). Off by default.
    pub allow_execute: bool,
    /// `--tool id=/absolute/path`: use this executable for a tool of the table (its version is still checked).
    pub tool_paths: BTreeMap<String, PathBuf>,
    /// The table of pins; the bundled one when `None`.
    pub tools: Option<Tools>,
    /// Time limit per tool.
    pub timeout: Duration,
    /// Output kept per tool, in bytes.
    pub max_output: usize,
    /// Extra environment variables for the tools (never the caller's whole environment).
    pub env: Vec<(String, String)>,
    /// What the caller says about the package, repeated in the report.
    pub base: Options,
}

impl AdapterOptions {
    /// Defaults: no execution of package code, 10 minutes and 32 MiB per tool.
    pub fn new(language: Language) -> Self {
        Self {
            language,
            public_registry: false,
            allow_execute: false,
            tool_paths: BTreeMap::new(),
            tools: None,
            timeout: Duration::from_secs(600),
            max_output: 32 * 1024 * 1024,
            env: Vec::new(),
            base: Options::default(),
        }
    }

    fn profile(&self) -> String {
        if self.public_registry {
            format!("{}-public-registry", self.language.name())
        } else {
            self.language.name().to_owned()
        }
    }
}

/// What a control does.
struct Control {
    id: &'static str,
    tool: &'static str,
    args: &'static [&'static str],
    parser: Parser,
    /// Runs code of the package.
    executes: bool,
}

const fn control(
    id: &'static str,
    tool: &'static str,
    args: &'static [&'static str],
    parser: Parser,
    executes: bool,
) -> Control {
    Control { id, tool, args, parser, executes }
}

fn controls(language: Language) -> Vec<Control> {
    match language {
        Language::Rust => vec![
            control(
                "rust.check",
                "cargo",
                &["check", "--all-targets", "--locked", "--message-format=json"],
                Parser::CargoMessages,
                true,
            ),
            control(
                "rust.clippy",
                "cargo-clippy",
                &["--all-targets", "--locked", "--message-format=json"],
                Parser::CargoMessages,
                true,
            ),
            control("rust.audit", "cargo-audit", &["--json"], Parser::CargoAudit, false),
            control("rust.test", "cargo", &["test", "--locked"], Parser::ExitOnly, true),
        ],
        Language::TypeScript => vec![
            control("ts.tsc", "tsc", &["--noEmit", "--pretty", "false"], Parser::Tsc, false),
            control("ts.eslint", "eslint", &["-f", "json", "."], Parser::Eslint, true),
            control("ts.audit", "npm", &["audit", "--json"], Parser::NpmAudit, false),
            control("ts.test", "npm", &["test", "--ignore-scripts"], Parser::ExitOnly, true),
        ],
        Language::Python => vec![
            control("py.ruff", "ruff", &["check", "--output-format", "json", "--no-cache", "."], Parser::Ruff, false),
            control("py.bandit", "bandit", &["-r", ".", "-f", "json", "-q"], Parser::Bandit, false),
            control(
                "py.audit",
                "pip-audit",
                &["-r", "requirements.txt", "-f", "json", "--no-deps", "--disable-pip"],
                Parser::PipAudit,
                false,
            ),
            control("py.test", "pytest", &["-q"], Parser::ExitOnly, true),
        ],
    }
}

const SECRETS: Control = control(
    "cross.secrets",
    "gitleaks",
    &[
        "detect",
        "--no-git",
        "--source",
        ".",
        "--redact",
        "--no-banner",
        "--exit-code",
        "0",
        "--report-format",
        "json",
        "--report-path",
        "-",
    ],
    Parser::Gitleaks,
    false,
);

/// Findings of a report stay under 500, what the Hub accepts.
const MAX_FINDINGS: usize = 480;

/// What this result does not say. Part of every adapter report.
pub fn limitations() -> Vec<String> {
    vec![
        "The findings are those of the external tools at the pinned versions of this ruleset's tool table. A control is \
         `passed` only when its tool ran and reported nothing; a control that did not run is `not_run`, and the overall \
         result is then never `passed`."
            .to_owned(),
        "Vulnerability controls compare dependencies with the advisory databases the tools use. A pass means no known \
         advisory matched, not that the code or its dependencies are safe."
            .to_owned(),
        "Controls that run the package's code (build scripts, tests, lint configuration) are only run when execution is \
         explicitly allowed, which belongs in an isolated CI job: the tools cannot be sandboxed from here."
            .to_owned(),
    ]
}

struct Outcome {
    status: Status,
    note: String,
    found: Vec<Found>,
}

fn skip(note: impl Into<String>) -> Outcome {
    Outcome { status: Status::NotRun, note: note.into(), found: Vec::new() }
}

fn tail(text: &str) -> String {
    let line = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut out: String = line.trim().chars().take(200).collect();
    if out.is_empty() {
        out = "no message".into();
    }
    out
}

fn run_control(c: &Control, root: &Path, options: &AdapterOptions, table: &Tools, scratch: &Path) -> Outcome {
    if c.executes && !options.allow_execute {
        return skip(
            "this control runs code of the package (build scripts, tests or lint configuration); it is allowed only in an \
             isolated CI job (--allow-execute)",
        );
    }
    let tool = match run::resolve(c.tool, table, options.tool_paths.get(c.tool).map(PathBuf::as_path), scratch) {
        Ok(tool) => tool,
        Err(
            reason @ (Unavailable::Missing(_)
            | Unavailable::Version { .. }
            | Unavailable::Digest { .. }
            | Unavailable::Unknown(_)),
        ) => {
            return skip(reason.to_string());
        }
    };
    if c.id == "py.audit" && !root.join("requirements.txt").is_file() {
        return skip("there is no requirements.txt to audit (pip-audit needs fully pinned requirements)");
    }
    let mut args = tool.prefix_args.clone();
    args.extend(c.args.iter().map(|a| (*a).to_owned()));
    let out = run::run(&tool.program, &args, root, options.timeout, options.max_output, &options.env);
    let err = |note: String| Outcome { status: Status::Error, note, found: Vec::new() };
    if out.timed_out {
        return err(format!("{} did not finish in {} seconds and was stopped", c.tool, options.timeout.as_secs()));
    }
    let Some(code) = out.code else {
        return err(format!("{} could not run: {}", c.tool, tail(&out.stderr_tail)));
    };
    if out.truncated {
        return err(format!("{} wrote more than {} bytes; the findings may be incomplete", c.tool, options.max_output));
    }
    if c.parser == Parser::ExitOnly {
        return if code == 0 {
            Outcome { status: Status::Passed, note: format!("{} {} passed", c.tool, tool.version), found: Vec::new() }
        } else {
            Outcome {
                status: Status::Failed,
                note: String::new(),
                found: vec![Found {
                    rule: "failed".into(),
                    severity: Severity::Medium,
                    message: format!("`{}` exited with status {code}: {}", c.tool, tail(&out.stderr_tail)),
                    location: None,
                    line: None,
                }],
            }
        };
    }
    match parse::parse(c.parser, &out.stdout, root) {
        Err(why) => err(format!("{why}; {} exited with {code}: {}", c.tool, tail(&out.stderr_tail))),
        Ok(found) if found.is_empty() && code != 0 => {
            err(format!("{} exited with {code} and reported nothing: {}", c.tool, tail(&out.stderr_tail)))
        }
        Ok(found) if found.is_empty() => {
            Outcome { status: Status::Passed, note: format!("{} {} found nothing", c.tool, tool.version), found }
        }
        Ok(found) => Outcome { status: Status::Failed, note: String::new(), found },
    }
}

fn read_json(root: &Path, name: &str) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(root.join(name)).ok()?).ok()
}

fn nonempty(value: Option<&Value>) -> bool {
    value.and_then(Value::as_object).is_some_and(|o| !o.is_empty())
}

/// `cross.lockfile`: `Ok(None)` pinned, `Ok(Some(problems))` not, `Err(reason)` does not apply.
fn lockfile(language: Language, root: &Path) -> Result<Vec<Found>, String> {
    let has = |f: &str| root.join(f).is_file();
    let problem = |message: &str, location: &str, line: Option<u32>| Found {
        rule: "unpinned".into(),
        severity: Severity::Medium,
        message: message.to_owned(),
        location: Some(location.to_owned()),
        line,
    };
    match language {
        Language::Rust => {
            if !has("Cargo.toml") {
                return Err("there is no Cargo.toml".into());
            }
            Ok(if has("Cargo.lock") {
                vec![]
            } else {
                vec![problem("Cargo.lock is not in the package.", "Cargo.toml", None)]
            })
        }
        Language::TypeScript => {
            let Some(package) = read_json(root, "package.json") else {
                return Err("there is no readable package.json".into());
            };
            let deps =
                ["dependencies", "devDependencies", "optionalDependencies"].iter().any(|k| nonempty(package.get(k)));
            if !deps {
                return Err("package.json declares no dependencies".into());
            }
            let locks =
                ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"];
            Ok(if locks.iter().any(|l| has(l)) {
                vec![]
            } else {
                vec![problem(
                    "No lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock) is in the package.",
                    "package.json",
                    None,
                )]
            })
        }
        Language::Python => {
            let locks = ["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"];
            if locks.iter().any(|l| has(l)) {
                return Ok(vec![]);
            }
            if has("requirements.txt") {
                let text = std::fs::read_to_string(root.join("requirements.txt")).map_err(|e| e.to_string())?;
                let mut found = Vec::new();
                for (i, raw) in text.lines().enumerate() {
                    let l = raw.split(" #").next().unwrap_or("").trim();
                    if l.is_empty() || l.starts_with('#') || l.starts_with('-') && !l.starts_with("-e") {
                        continue;
                    }
                    let pinned = l.contains("==") || l.contains(" @ ");
                    if !pinned {
                        found.push(problem(
                            "A requirement is not pinned with `==` (or to a URL with a hash).",
                            "requirements.txt",
                            u32::try_from(i + 1).ok(),
                        ));
                    }
                }
                return Ok(found);
            }
            if has("pyproject.toml") || has("setup.py") {
                let declares =
                    std::fs::read_to_string(root.join("pyproject.toml")).is_ok_and(|t| t.contains("dependencies"));
                return if declares || has("setup.py") {
                    Ok(vec![problem(
                        "Dependencies are declared but no lock file or pinned requirements.txt is in the package.",
                        "pyproject.toml",
                        None,
                    )])
                } else {
                    Err("no dependencies are declared".into())
                };
            }
            Err("there is no Python project file".into())
        }
    }
}

/// `cross.install-scripts`.
fn install_scripts(language: Language, root: &Path) -> Vec<Found> {
    let problem = |rule: &str, message: String, location: &str| Found {
        rule: rule.to_owned(),
        severity: Severity::Medium,
        message,
        location: Some(location.to_owned()),
        line: None,
    };
    let mut found = Vec::new();
    match language {
        Language::Rust => {
            if root.join("build.rs").is_file() {
                found.push(problem("build-rs", "build.rs runs code when the package is built.".into(), "build.rs"));
            }
        }
        Language::TypeScript => {
            if let Some(package) = read_json(root, "package.json") {
                for hook in ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepack"] {
                    if package["scripts"][hook].is_string() {
                        found.push(problem(
                            hook,
                            format!("The `{hook}` script runs code when the package is installed or packed."),
                            "package.json",
                        ));
                    }
                }
            }
        }
        Language::Python => {
            if root.join("setup.py").is_file() {
                found.push(problem(
                    "setup-py",
                    "setup.py runs code when the package is built or installed.".into(),
                    "setup.py",
                ));
            }
        }
    }
    found
}

fn finding(
    rule: &Rule,
    status: Status,
    id: String,
    message: String,
    location: Option<String>,
    line: Option<u32>,
    severity: Severity,
) -> Finding {
    let clip = |s: String, n: usize| {
        if s.chars().count() <= n { s } else { s.chars().take(n - 1).chain(['\u{2026}']).collect() }
    };
    let _ = rule;
    Finding {
        rule_id: clip(id, 100),
        severity,
        status,
        message: clip(message, 1000),
        location: location.map(|l| clip(l, 300)),
        line,
        heuristic: false,
    }
}

/// Runs the adapter of `options.language` on the package in `root`.
pub fn analyze(root: &Path, options: &AdapterOptions) -> Result<Report, CheckError> {
    let set = ruleset::adapters();
    let profile = options.profile();
    let rules = set.rules_of(&profile).ok_or_else(|| {
        CheckError::UnknownProfile(profile.clone(), set.profiles.keys().cloned().collect::<Vec<_>>().join(", "))
    })?;
    options.base.provenance.validate().map_err(CheckError::BadProvenance)?;
    if !root.is_dir() {
        return Err(CheckError::NotADirectory(root.display().to_string()));
    }
    let table = options.tools.as_ref().unwrap_or_else(|| Tools::bundled());
    let scratch = std::env::temp_dir();
    let cap = (MAX_FINDINGS / rules.len().max(1)).max(1);

    let mut all: Vec<Control> = controls(options.language);
    all.push(SECRETS);
    let mut findings = Vec::new();
    for rule in &rules {
        let (status, note, found) = if let Some(c) = all.iter().find(|c| c.id == rule.id) {
            let o = run_control(c, root, options, table, &scratch);
            (o.status, o.note, o.found)
        } else if rule.id == "cross.lockfile" {
            match lockfile(options.language, root) {
                Ok(found) if found.is_empty() => (Status::Passed, rule.title.clone(), found),
                Ok(found) => (Status::Failed, String::new(), found),
                Err(why) => (Status::NotApplicable, why, vec![]),
            }
        } else if rule.id == "cross.install-scripts" {
            let found = install_scripts(options.language, root);
            if found.is_empty() {
                (Status::Passed, rule.title.clone(), found)
            } else {
                (Status::Failed, String::new(), found)
            }
        } else {
            (Status::Error, format!("rule {} has no implementation", rule.id), vec![])
        };
        match status {
            Status::Failed => {
                let mut found = found;
                found.sort_by(|a, b| {
                    (&a.location, a.line, &a.rule, &a.message).cmp(&(&b.location, b.line, &b.rule, &b.message))
                });
                found.dedup();
                let total = found.len();
                for f in found.into_iter().take(cap) {
                    let message = if f.message.is_empty() {
                        rule.remediation.clone()
                    } else {
                        format!("{} {}", f.message, rule.remediation)
                    };
                    findings.push(finding(
                        rule,
                        Status::Failed,
                        format!(
                            "{}.{}",
                            rule.id,
                            f.rule.strip_prefix("clippy.").filter(|_| rule.id == "rust.clippy").unwrap_or(&f.rule)
                        ),
                        message,
                        f.location,
                        f.line,
                        f.severity,
                    ));
                }
                if total > cap {
                    findings.push(finding(
                        rule,
                        Status::Failed,
                        rule.id.clone(),
                        format!("{} more findings of this control are not listed.", total - cap),
                        None,
                        None,
                        rule.severity,
                    ));
                }
            }
            _ => {
                let message = if note.is_empty() { rule.title.clone() } else { note };
                findings.push(finding(rule, status, rule.id.clone(), message, None, None, rule.severity));
            }
        }
    }

    let verdict = Verdict::of(findings.iter().map(|f| f.status));
    let (name, version) = read_json(root, "shard.json")
        .map(|m| (m["name"].as_str().map(str::to_owned), m["version"].as_str().map(str::to_owned)))
        .unwrap_or_default();
    let digest = treehash::hash_dir(root, &options.base.limits).ok();
    Ok(Report {
        schema_version: crate::model::SCHEMA_VERSION.to_owned(),
        checker: Checker { name: CHECKER_NAME.to_owned(), version: CHECKER_VERSION.to_owned() },
        ruleset: RulesetRef { id: set.id.clone(), version: set.version.clone(), profile },
        subject: Subject {
            kind: SubjectKind::Shard,
            name,
            version,
            tree_digest: digest.as_ref().map(ToString::to_string),
            files: digest.as_ref().map(treehash::TreeDigest::files),
        },
        provenance: Some(options.base.provenance.clone()).filter(|p| !p.is_empty()),
        verdict,
        findings,
        limitations: limitations(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_control_of_a_profile_is_implemented_and_has_a_tool_in_the_table() {
        let set = ruleset::adapters();
        let table = Tools::bundled();
        for lang in [Language::Rust, Language::TypeScript, Language::Python] {
            let mut all = controls(lang);
            all.push(SECRETS);
            for c in &all {
                assert!(table.tools.contains_key(c.tool), "{} has no tool {}", c.id, c.tool);
                assert!(set.rule(c.id).is_some(), "{} is not in the ruleset", c.id);
            }
            for rule in set.rules_of(lang.name()).unwrap() {
                assert!(all.iter().any(|c| c.id == rule.id), "{} has no control", rule.id);
            }
        }
    }
}
