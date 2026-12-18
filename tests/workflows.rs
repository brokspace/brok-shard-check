//! The workflows this project ships and recommends keep untrusted pull requests apart from trusted releases: they pass
//! their own linter, and the linter finds what it is meant to find (brokspace/brok#93: "a malicious PR cannot access
//! secrets").

use std::path::{Path, PathBuf};

use brok_shard_check::workflows::lint;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn shipped() -> Vec<PathBuf> {
    let mut files =
        vec![root().join(".github/workflows/action-test.yml"), root().join(".github/workflows/release-demo.yml")];
    for entry in std::fs::read_dir(root().join("templates")).unwrap() {
        files.push(entry.unwrap().path());
    }
    files
}

#[test]
fn the_shipped_workflows_pass_their_own_linter() {
    let files = shipped();
    assert!(files.len() >= 3);
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        let findings = lint(&name, &std::fs::read_to_string(&file).unwrap());
        // The templates carry a placeholder commit for the action that the user replaces: that is a SHA, so it passes.
        assert!(findings.is_empty(), "{name}: {findings:#?}");
    }
}

#[test]
fn the_analysis_template_cannot_reach_a_secret_or_sign() {
    let full = std::fs::read_to_string(root().join("templates/shard-check.yml")).unwrap();
    // The comments explain; only the YAML counts.
    let text: String = full.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
    assert!(text.contains("pull_request:") && !text.contains("pull_request_target"));
    assert!(!text.contains("secrets."), "reads no secret");
    assert!(!text.contains("id-token") && !text.contains("attestations"), "signs nothing");
    assert!(!text.contains(": write"), "has no write permission");
}

#[test]
fn the_release_template_runs_only_on_tags_and_is_the_only_one_that_signs() {
    let release = std::fs::read_to_string(root().join("templates/release.yml")).unwrap();
    assert!(release.contains("tags:") && !release.contains("pull_request"));
    assert!(release.contains("id-token: write") && release.contains("attestations: write"));
    // Signing is scoped to the job, not granted to the whole workflow.
    assert!(release.starts_with('#') && release.contains("\npermissions:\n  contents: read\n"));
}

#[test]
fn every_way_a_malicious_pull_request_could_get_a_secret_is_refused() {
    let sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    let attacks: &[(&str, &str, String)] = &[
        ("pull_request_target that checks out the PR", "wf.pr-target",
         format!("on: pull_request_target\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - uses: actions/checkout@{sha}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n          persist-credentials: false\n")),
        ("workflow_run that checks out code", "wf.pr-target",
         format!("on:\n  workflow_run:\n    workflows: [CI]\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - uses: actions/checkout@{sha}\n")),
        ("a secret read on a pull request", "wf.secrets",
         "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - run: echo\n        env:\n          K: ${{ secrets.PUBLISH_TOKEN }}\n".into()),
        ("a mutable action tag", "wf.pin",
         "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - uses: some/action@v1\n".into()),
        ("a branch name in a script", "wf.injection",
         "on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - run: echo ${{ github.head_ref }}\n".into()),
        ("a write token on a pull request", "wf.permissions",
         "on: pull_request\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - run: true\n".into()),
        ("signing on a pull request", "wf.signing-trigger",
         "on: pull_request\npermissions:\n  id-token: write\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - run: true\n".into()),
        ("credentials left in the checkout", "wf.persist-credentials",
         format!("on: pull_request\npermissions: {{}}\njobs:\n  a:\n    runs-on: x\n    timeout-minutes: 1\n    steps:\n      - uses: actions/checkout@{sha}\n")),
    ];
    for (what, rule, yaml) in attacks {
        let found = lint("attack.yml", yaml);
        assert!(found.iter().any(|f| f.rule == *rule), "{what}: expected {rule}, got {found:#?}");
    }
}

#[test]
fn the_end_to_end_demo_signs_only_outside_pull_requests_and_the_test_job_gets_no_token() {
    let yaml = |f: &str| -> String {
        std::fs::read_to_string(root().join(f))
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let demo = yaml(".github/workflows/release-demo.yml");
    assert!(!demo.contains("pull_request"), "the signing demo never runs for a pull request");
    assert!(demo.contains("id-token: write") && demo.contains("\npermissions:\n  contents: read\n"));
    let test = yaml(".github/workflows/action-test.yml");
    assert!(test.contains("pull_request:") && !test.contains("pull_request_target"));
    assert!(!test.contains("id-token") && !test.contains("secrets."));
    assert!(test.contains("ACTIONS_ID_TOKEN_REQUEST_URL"), "the run-time check is still there");
}
