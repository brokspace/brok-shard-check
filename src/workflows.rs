//! A linter for GitHub Actions workflows that keeps untrusted pull requests apart from trusted release workflows
//! (brokspace/brok#93). It reads YAML; it runs nothing. The rules are the ones that decide whether a malicious pull
//! request can reach a secret, a write token or a signing identity:
//!
//! | id | what it checks |
//! |---|---|
//! | `wf.pr-target` | `pull_request_target` and `workflow_run` run with secrets in the context of the base: a workflow with either must not check out code |
//! | `wf.pin` | every third-party action is pinned by a full commit SHA |
//! | `wf.permissions` | a top-level `permissions` exists, is not `write-all`, and a workflow that untrusted pull requests trigger has no write to contents, id-token, attestations, packages, actions or deployments |
//! | `wf.secrets` | a workflow that untrusted pull requests trigger reads no secret but `GITHUB_TOKEN` |
//! | `wf.persist-credentials` | checkout in such a workflow sets `persist-credentials: false` |
//! | `wf.injection` | no `run:` script interpolates attacker-controlled event data (titles, branch names, comment bodies) |
//! | `wf.signing-trigger` | a workflow that can sign (`id-token` or `attestations` write) is not triggered by pull requests, issues or comments |
//! | `wf.timeout` | every job has a `timeout-minutes` |

use serde::Serialize;
use serde_yaml_ng::Value;

/// One problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// The rule.
    pub rule: &'static str,
    /// The workflow file name.
    pub file: String,
    /// The job, when the problem is in one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    /// What is wrong and what to do.
    pub message: String,
}

/// Triggers that start a workflow from a pull request or other untrusted input.
const UNTRUSTED: &[&str] = &[
    "pull_request",
    "pull_request_target",
    "issue_comment",
    "issues",
    "pull_request_review",
    "pull_request_review_comment",
    "discussion",
    "discussion_comment",
    "fork",
];
/// Event data an outsider writes.
const TAINTED: &[&str] = &[
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.pages",
    "github.event.commits",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.head_ref",
];
const WRITE_FOR_UNTRUSTED: &[&str] = &["contents", "id-token", "attestations", "packages", "actions", "deployments"];

fn triggers(doc: &Value) -> Vec<String> {
    let on = doc.get("on");
    match on {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Sequence(seq)) => seq.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        Some(Value::Mapping(map)) => map.keys().filter_map(|k| k.as_str().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

fn is_sha(reference: &str) -> bool {
    reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Permission names set to `write` in a `permissions` value (`write-all` counts as every one).
fn writes(permissions: &Value) -> Vec<String> {
    match permissions {
        Value::String(s) if s == "write-all" => WRITE_FOR_UNTRUSTED.iter().map(|s| (*s).to_owned()).collect(),
        Value::Mapping(map) => map
            .iter()
            .filter(|(_, v)| v.as_str() == Some("write"))
            .filter_map(|(k, _)| k.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn steps(job: &Value) -> Vec<&Value> {
    job.get("steps").and_then(Value::as_sequence).map(|s| s.iter().collect()).unwrap_or_default()
}

fn uses_of(step: &Value) -> Option<&str> {
    step.get("uses").and_then(Value::as_str)
}

fn is_checkout(uses: &str) -> bool {
    uses.split('@').next().is_some_and(|name| name.eq_ignore_ascii_case("actions/checkout"))
}

/// Strings of a value, recursively (for secrets and expressions).
fn texts<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::String(s) => out.push(s),
        Value::Sequence(seq) => seq.iter().for_each(|v| texts(v, out)),
        Value::Mapping(map) => map.iter().for_each(|(k, v)| {
            texts(k, out);
            texts(v, out);
        }),
        _ => {}
    }
}

/// Lints the workflow `text` named `file`.
pub fn lint(file: &str, text: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut add = |rule, job: Option<&str>, message: String| {
        found.push(Finding { rule, file: file.to_owned(), job: job.map(str::to_owned), message });
    };
    let doc: Value = match serde_yaml_ng::from_str(text) {
        Ok(doc) => doc,
        Err(e) => {
            add("wf.parse", None, format!("not valid YAML: {e}"));
            return found;
        }
    };
    let on = triggers(&doc);
    let untrusted = on.iter().any(|t| UNTRUSTED.contains(&t.as_str()));
    let jobs: Vec<(String, &Value)> = doc
        .get("jobs")
        .and_then(Value::as_mapping)
        .map(|m| m.iter().filter_map(|(k, v)| Some((k.as_str()?.to_owned(), v))).collect())
        .unwrap_or_default();

    // Permissions: workflow level and per job.
    let top = doc.get("permissions");
    match top {
        None => add(
            "wf.permissions",
            None,
            "no top-level `permissions`: the token gets the repository default, which may be write".into(),
        ),
        Some(Value::String(s)) if s == "write-all" => {
            add("wf.permissions", None, "`permissions: write-all` gives every write scope".into())
        }
        _ => {}
    }
    let mut signing = writes(top.unwrap_or(&Value::Null)).iter().any(|p| p == "id-token" || p == "attestations");
    let mut effective: Vec<(Option<String>, Vec<String>)> = vec![(None, writes(top.unwrap_or(&Value::Null)))];
    for (name, job) in &jobs {
        if let Some(p) = job.get("permissions") {
            let w = writes(p);
            signing |= w.iter().any(|p| p == "id-token" || p == "attestations");
            effective.push((Some(name.clone()), w));
        }
        if job.get("timeout-minutes").is_none() && job.get("uses").is_none() {
            add("wf.timeout", Some(name), "no `timeout-minutes`: a stuck job runs for six hours".into());
        }
    }
    if untrusted {
        for (job, w) in &effective {
            for permission in w.iter().filter(|p| WRITE_FOR_UNTRUSTED.contains(&p.as_str())) {
                add(
                    "wf.permissions",
                    job.as_deref(),
                    format!("`{permission}: write` in a workflow that pull requests or issues trigger"),
                );
            }
        }
    }
    if signing && untrusted {
        add(
            "wf.signing-trigger",
            None,
            format!(
                "can sign (`id-token` or `attestations` write) but is triggered by {}: only a trusted event (a tag, a release, a push to the default branch) may sign",
                on.iter().filter(|t| UNTRUSTED.contains(&t.as_str())).cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }

    let privileged = on.iter().any(|t| t == "pull_request_target" || t == "workflow_run");
    for (name, job) in &jobs {
        if let Some(uses) = job.get("uses").and_then(Value::as_str) {
            // A reusable workflow: pinned like an action unless it is local.
            check_pin(&mut add, Some(name), uses);
        }
        for step in steps(job) {
            if let Some(uses) = uses_of(step) {
                check_pin(&mut add, Some(name), uses);
                if is_checkout(uses) {
                    if privileged {
                        add("wf.pr-target", Some(name), "checks out code in a workflow that runs with the base repository's secrets (`pull_request_target` or `workflow_run`): the code may be an attacker's".into());
                    }
                    if untrusted && step["with"]["persist-credentials"] != Value::Bool(false) {
                        add("wf.persist-credentials", Some(name), "checkout without `persist-credentials: false` leaves the token in `.git/config` for every later step".into());
                    }
                }
            }
            if let Some(run) = step.get("run").and_then(Value::as_str) {
                for tainted in TAINTED {
                    if run.contains(&format!("${{{{ {tainted}")) || run.contains(&format!("${{{{{tainted}")) {
                        add(
                            "wf.injection",
                            Some(name),
                            format!(
                                "`run` interpolates `{tainted}`, which an outsider controls: pass it through `env:` and quote it"
                            ),
                        );
                    }
                }
            }
        }
        if untrusted {
            let mut all = Vec::new();
            texts(job, &mut all);
            for text in all {
                let mut rest = text;
                while let Some(i) = rest.find("secrets.") {
                    let name_part: String =
                        rest[i + 8..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if name_part != "GITHUB_TOKEN" {
                        add(
                            "wf.secrets",
                            Some(name),
                            format!("reads `secrets.{name_part}` in a workflow that pull requests or issues trigger"),
                        );
                    }
                    rest = &rest[i + 8..];
                }
                if text.contains("secrets: inherit") {
                    add(
                        "wf.secrets",
                        Some(name),
                        "`secrets: inherit` passes every secret to a reusable workflow".into(),
                    );
                }
            }
            if job.get("secrets").and_then(Value::as_str) == Some("inherit") {
                add("wf.secrets", Some(name), "`secrets: inherit` passes every secret to a reusable workflow".into());
            }
        }
    }
    if privileged && jobs.is_empty() {
        // Nothing to say.
    }
    found.sort_by(|a, b| (&a.rule, &a.job, &a.message).cmp(&(&b.rule, &b.job, &b.message)));
    found.dedup();
    found
}

fn check_pin(add: &mut impl FnMut(&'static str, Option<&str>, String), job: Option<&String>, uses: &str) {
    if uses.starts_with("./") || uses.starts_with("docker://") && uses.contains("@sha256:") {
        return;
    }
    match uses.rsplit_once('@') {
        Some((_, reference)) if is_sha(reference) => {}
        Some((name, reference)) => add(
            "wf.pin",
            job.map(String::as_str),
            format!("`{name}` is pinned to `{reference}`, a tag or branch that can move: pin a full commit SHA"),
        ),
        None => add("wf.pin", job.map(String::as_str), format!("`{uses}` has no version: pin a full commit SHA")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(yaml: &str) -> Vec<&'static str> {
        lint("w.yml", yaml).into_iter().map(|f| f.rule).collect()
    }

    const SHA: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";

    #[test]
    fn a_safe_pull_request_workflow_has_no_findings() {
        let y = format!(
            "on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@{SHA}\n        with:\n          persist-credentials: false\n      - run: echo hi\n"
        );
        assert_eq!(rules(&y), Vec::<&str>::new());
    }

    #[test]
    fn the_classic_mistakes_are_found() {
        let y = "on: [pull_request_target]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: echo ${{ github.event.pull_request.title }}\n      - run: deploy ${{ secrets.DEPLOY_KEY }}\n";
        let r = rules(y);
        for rule in [
            "wf.pr-target",
            "wf.pin",
            "wf.permissions",
            "wf.secrets",
            "wf.persist-credentials",
            "wf.injection",
            "wf.timeout",
        ] {
            assert!(r.contains(&rule), "{rule} in {r:?}");
        }
    }

    #[test]
    fn signing_needs_a_trusted_trigger() {
        let y = "on: pull_request\npermissions:\n  id-token: write\n  attestations: write\n  contents: read\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 5\n    steps:\n      - run: true\n";
        assert!(rules(y).contains(&"wf.signing-trigger"));
        let ok = "on:\n  push:\n    tags: ['v*']\npermissions:\n  id-token: write\n  attestations: write\n  contents: write\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 5\n    steps:\n      - run: true\n";
        assert_eq!(rules(ok), Vec::<&str>::new());
    }

    #[test]
    fn github_token_is_the_only_secret_a_pull_request_may_read_and_inherit_is_not_allowed() {
        let y = "on: pull_request\npermissions: {}\njobs:\n  a:\n    uses: org/repo/.github/workflows/x.yml@0123456789012345678901234567890123456789\n    secrets: inherit\n";
        assert!(rules(y).contains(&"wf.secrets"));
        let token = "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - run: echo\n        env:\n          T: ${{ secrets.GITHUB_TOKEN }}\n";
        assert_eq!(rules(token), Vec::<&str>::new());
    }

    #[test]
    fn invalid_yaml_is_reported() {
        assert_eq!(rules("a: [unclosed"), vec!["wf.parse"]);
    }
}
