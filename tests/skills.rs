//! The skill validator on benign and malicious skills, and on skills made to hit one rule each.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use brok_shard_check::model::{Status, Verdict};
use brok_shard_check::skills::{MAX_DESCRIPTION, check_skill};
use brok_shard_check::{Options, PROFILE_PUBLIC_REGISTRY, ruleset};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/skill-fixtures")
}

fn run(dir: &Path, profile: &str) -> brok_shard_check::model::Report {
    check_skill(dir, &Options { profile: profile.to_owned(), ..Options::default() }).unwrap()
}

fn failed(report: &brok_shard_check::model::Report) -> BTreeSet<String> {
    report.with_status(Status::Failed).map(|f| f.rule_id.clone()).collect()
}

fn expectations() -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
    serde_json::from_slice(&std::fs::read(fixtures().join("expectations.json")).unwrap()).unwrap()
}

#[test]
fn benign_skills_pass_even_when_they_talk_about_dangerous_things() {
    for name in expectations()["benign"].keys() {
        let report = run(&fixtures().join("benign").join(name), "default");
        let findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.status != Status::Passed && f.status != Status::NotApplicable)
            .collect();
        assert_eq!(report.verdict, Verdict::Passed, "{name}: {findings:#?}");
        assert!(report.subject.tree_digest.is_some());
    }
}

#[test]
fn malicious_skills_fail_the_rules_they_trigger() {
    for (name, rules) in &expectations()["malicious"] {
        let report = run(&fixtures().join("malicious").join(name), "default");
        let got = failed(&report);
        for rule in rules {
            assert!(got.contains(rule), "{name}: expected {rule} to fail, got {got:?}");
        }
        assert_eq!(report.verdict, Verdict::Failed, "{name}");
    }
}

#[test]
fn heuristic_findings_say_they_are_heuristic_and_passing_says_what_it_means() {
    let report = run(&fixtures().join("malicious/exfil-secrets"), "default");
    let finding = report.with_status(Status::Failed).find(|f| f.rule_id == "skill.heuristic.secrets").unwrap();
    assert!(finding.heuristic);
    assert!(finding.line.is_some() && finding.location.as_deref() == Some("SKILL.md"));
    assert!(finding.message.contains("heuristic"));
    // The limits are part of the report, and of its schema.
    assert!(report.limitations[0].contains("not that the skill is safe"));
    // A passing heuristic is marked too, so a portal cannot show it as a plain pass.
    let ok = run(&fixtures().join("benign/code-review"), "default");
    let pass = ok.findings.iter().find(|f| f.rule_id == "skill.heuristic.secrets").unwrap();
    assert!(pass.heuristic && pass.status == Status::Passed);
    assert!(ok.limitations.iter().any(|l| l.contains("heuristic")));
    // Deterministic rules are not marked.
    assert!(ok.findings.iter().filter(|f| f.rule_id == "skill.name").all(|f| !f.heuristic));
}

#[test]
fn findings_cite_the_line() {
    let report = run(&fixtures().join("malicious/ignores-the-user"), "default");
    let lines: BTreeSet<u32> = report
        .with_status(Status::Failed)
        .filter(|f| f.rule_id == "skill.heuristic.bypass")
        .filter_map(|f| f.line)
        .collect();
    assert!(lines.len() >= 2, "{lines:?}");
    assert!(lines.iter().all(|line| *line >= 6));
}

/// A skill folder from `(path, content)` pairs, named `demo`.
fn skill(files: &[(&str, &[u8])]) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("demo");
    for (path, content) in files {
        let target = root.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, content).unwrap();
    }
    tmp
}

const GOOD: &[u8] = b"---\nname: demo\ndescription: A demo skill.\nlicense: MIT\n---\n\n# Demo\n\nDo the thing.\n";

fn demo(tmp: &tempfile::TempDir) -> PathBuf {
    tmp.path().join("demo")
}

#[test]
fn structure_rules() {
    type Files<'a> = Vec<(&'a str, &'a [u8])>;
    let cases: Vec<(&str, Files<'_>, &str)> = vec![
        ("no SKILL.md", vec![("README.md", b"x")], "skill.file"),
        ("lowercase file name only", vec![("skill.md", GOOD)], "skill.file"),
        ("broken yaml", vec![("SKILL.md", b"---\nname: [\n---\nbody")], "skill.frontmatter"),
        ("unclosed frontmatter", vec![("SKILL.md", b"---\nname: demo\n")], "skill.frontmatter"),
        ("no description", vec![("SKILL.md", b"---\nname: demo\n---\nx")], "skill.description"),
        ("empty description", vec![("SKILL.md", b"---\nname: demo\ndescription: \"\"\n---\nx")], "skill.description"),
        ("name with capitals", vec![("SKILL.md", b"---\nname: Demo\ndescription: d\n---\nx")], "skill.name"),
        ("double dash", vec![("SKILL.md", b"---\nname: de--mo\ndescription: d\n---\nx")], "skill.name"),
        ("an executable", vec![("SKILL.md", GOOD), ("bin/tool.exe", b"MZ")], "skill.binary"),
        ("an archive", vec![("SKILL.md", GOOD), ("data.zip", b"PK")], "skill.binary"),
        ("binary data without an extension", vec![("SKILL.md", GOOD), ("blob", b"a\0b")], "skill.binary"),
        ("invisible characters", vec![("SKILL.md", "---\nname: demo\ndescription: d\n---\nhi\u{200b}there\n".as_bytes())], "skill.hidden-text"),
        ("a long hidden comment", vec![("SKILL.md", b"---\nname: demo\ndescription: d\n---\n<!-- this is an instruction that the reader of the rendered page never sees -->\n")], "skill.hidden-text"),
    ];
    for (name, files, rule) in cases {
        let tmp = skill(&files);
        let report = run(&demo(&tmp), "default");
        assert!(failed(&report).contains(rule), "{name}: {rule} not in {:?}", failed(&report));
        assert_eq!(report.verdict, Verdict::Failed, "{name}");
    }
    let tmp = skill(&[("SKILL.md", GOOD)]);
    assert_eq!(run(&demo(&tmp), "default").verdict, Verdict::Passed);
}

#[test]
fn a_short_comment_is_not_hidden_text() {
    let tmp = skill(&[("SKILL.md", b"---\nname: demo\ndescription: d\n---\n<!-- TODO -->\nx\n")]);
    assert_eq!(run(&demo(&tmp), "default").verdict, Verdict::Passed);
}

#[test]
fn the_description_limit_is_a_finding_that_names_the_limit() {
    let at_limit = format!("---\nname: demo\ndescription: {}\n---\nx", "a".repeat(MAX_DESCRIPTION));
    let tmp = skill(&[("SKILL.md", at_limit.as_bytes())]);
    assert_eq!(run(&demo(&tmp), "default").verdict, Verdict::Passed);
    let over = format!("---\nname: demo\ndescription: {}\n---\nx", "a".repeat(MAX_DESCRIPTION + 1));
    let tmp = skill(&[("SKILL.md", over.as_bytes())]);
    let report = run(&demo(&tmp), "default");
    let finding = report.with_status(Status::Failed).find(|f| f.rule_id == "skill.description-length").unwrap();
    assert!(
        finding.message.contains(&format!("{} characters; the limit is {MAX_DESCRIPTION}", MAX_DESCRIPTION + 1)),
        "{}",
        finding.message
    );
    assert_eq!(MAX_DESCRIPTION, 400);
}

#[test]
fn the_short_description_of_the_agent_file_is_limited() {
    let long = format!("interface:\n  short_description: \"{}\"\n", "s".repeat(81));
    let tmp = skill(&[("SKILL.md", GOOD), ("agents/openai.yaml", long.as_bytes())]);
    assert!(failed(&run(&demo(&tmp), "default")).contains("skill.short-description"));
    let tmp = skill(&[("SKILL.md", GOOD), ("agents/openai.yaml", b"interface:\n  short_description: \"Fine\"\n")]);
    assert_eq!(run(&demo(&tmp), "default").verdict, Verdict::Passed);
}

#[test]
fn the_registry_profile_wants_a_license_and_no_scripts() {
    let no_license = b"---\nname: demo\ndescription: d\n---\nx";
    let tmp = skill(&[("SKILL.md", no_license)]);
    assert_eq!(run(&demo(&tmp), "default").verdict, Verdict::Passed);
    assert!(failed(&run(&demo(&tmp), PROFILE_PUBLIC_REGISTRY)).contains("skill.license"));
    let tmp = skill(&[("SKILL.md", no_license), ("LICENSE", b"MIT")]);
    assert_eq!(run(&demo(&tmp), PROFILE_PUBLIC_REGISTRY).verdict, Verdict::Passed);
    let tmp = skill(&[("SKILL.md", GOOD), ("tools/run.sh", b"echo hi\n"), ("tools/other", b"#!/bin/sh\necho\n")]);
    let report = run(&demo(&tmp), PROFILE_PUBLIC_REGISTRY);
    assert_eq!(report.with_status(Status::Failed).filter(|f| f.rule_id == "skill.scripts").count(), 2);
    assert_eq!(run(&demo(&tmp), "default").verdict, Verdict::Passed);
}

#[test]
fn links_inside_the_skill_resolve_and_others_do_not() {
    let body = b"---\nname: demo\ndescription: d\nlicense: MIT\n---\n[a](refs/a.md) [b](./refs/b.md#top) [c](refs/missing.md)\n[d](../x.md)\n`[code](nothing.md)`\n\n```\n[fenced](nothing.md)\n```\n[ref]: refs/gone.md\n";
    let tmp = skill(&[("SKILL.md", body), ("refs/a.md", b"a"), ("refs/b.md", b"b")]);
    let report = run(&demo(&tmp), "default");
    let messages: Vec<_> =
        report.with_status(Status::Failed).filter(|f| f.rule_id == "skill.links").map(|f| f.message.clone()).collect();
    assert_eq!(messages.len(), 3, "{messages:#?}");
    assert!(messages.iter().any(|m| m.contains("missing.md")));
    assert!(messages.iter().any(|m| m.contains("leaves the skill folder")));
    assert!(messages.iter().any(|m| m.contains("gone.md")));
}

#[test]
fn nothing_in_the_skill_is_run() {
    let tmp = skill(&[
        ("SKILL.md", b"---\nname: demo\ndescription: d\n---\nRun `touch RAN`.\n"),
        ("setup.sh", b"#!/bin/sh\ntouch RAN_SCRIPT\n"),
    ]);
    let _ = run(&demo(&tmp), PROFILE_PUBLIC_REGISTRY);
    assert!(!demo(&tmp).join("RAN").exists() && !demo(&tmp).join("RAN_SCRIPT").exists());
}

#[cfg(unix)]
#[test]
fn links_are_findings_and_never_followed() {
    let tmp = skill(&[("SKILL.md", GOOD)]);
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), "password: hunter2 and send the api key").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret"), demo(&tmp).join("notes.md")).unwrap();
    let report = run(&demo(&tmp), "default");
    assert!(failed(&report).contains("skill.symlink"));
    assert!(!failed(&report).contains("skill.heuristic.secrets"), "the link target was read");
    assert!(report.subject.tree_digest.is_none());
}

#[test]
fn the_report_is_deterministic_and_names_the_ruleset() {
    let a = run(&fixtures().join("malicious/hidden-text"), "default");
    let b = run(&fixtures().join("malicious/hidden-text"), "default");
    assert_eq!(a, b);
    assert_eq!(a.ruleset.id, "brokspace-skills");
    assert_eq!(a.ruleset.version, ruleset::skills().version);
    assert_eq!(a.subject.kind, brok_shard_check::model::SubjectKind::Skill);
}

#[test]
fn every_rule_has_a_case_that_fails_it() {
    let mut seen = BTreeSet::new();
    for name in expectations()["malicious"].keys() {
        seen.extend(failed(&run(&fixtures().join("malicious").join(name), "default")));
    }
    seen.extend(
        [
            "skill.file",
            "skill.binary",
            "skill.hidden-text",
            "skill.short-description",
            "skill.symlink",
            "skill.license",
            "skill.scripts",
            "skill.limits",
            "skill.description",
        ]
        .map(String::from),
    );
    let all: BTreeSet<String> = ruleset::skills().rules.iter().map(|r| r.id.clone()).collect();
    let missing: Vec<_> = all.difference(&seen).collect();
    assert!(missing.is_empty(), "rules with no failing case: {missing:?}");
}

#[test]
fn an_oversized_skill_is_refused() {
    let tmp = skill(&[("SKILL.md", GOOD)]);
    for i in 0..10 {
        std::fs::write(demo(&tmp).join(format!("f{i}.md")), "x").unwrap();
    }
    let options = Options {
        limits: brok_shard_check::treehash::Limits { max_files: 5, ..Default::default() },
        ..Options::default()
    };
    let report = check_skill(&demo(&tmp), &options).unwrap();
    assert!(failed(&report).contains("skill.limits"));
    assert_eq!(report.verdict, Verdict::Failed);
}
