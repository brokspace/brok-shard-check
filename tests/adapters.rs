//! The language adapters with fake tools: a script that prints what the real tool prints. No real tool is needed, and
//! the tests are about what the checker does with the output (and with its absence), not about the tools.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn bin(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

struct Env {
    dir: tempfile::TempDir,
    empty: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap(), empty: tempfile::tempdir().unwrap() }
    }
    fn pkg(&self, files: &[(&str, &str)]) -> PathBuf {
        let root = self.dir.path().join("pkg");
        std::fs::create_dir_all(&root).unwrap();
        for (name, content) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        root
    }
    fn tools(&self) -> PathBuf {
        let t = self.dir.path().join("tools");
        std::fs::create_dir_all(&t).unwrap();
        t
    }
    /// Runs the checker with a PATH that holds nothing, so only `--tool` executables exist.
    fn run(&self, args: &[String]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_brok-shard-check"))
            .arg("adapters")
            .args(args)
            .env_clear()
            .env("PATH", self.empty.path())
            .env("SECRET_TOKEN", "hunter2-not-for-tools")
            .output()
            .unwrap()
    }
}

fn args(pkg: &Path, rest: &[&str]) -> Vec<String> {
    let mut v = vec![pkg.display().to_string(), "--format".into(), "json".into()];
    v.extend(rest.iter().map(|s| (*s).to_owned()));
    v
}

fn report(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
}

fn status_of<'a>(report: &'a Value, rule: &str) -> Vec<&'a Value> {
    report["findings"].as_array().unwrap().iter().filter(|f| f["ruleId"].as_str().unwrap().starts_with(rule)).collect()
}

const RUST_FILES: &[(&str, &str)] = &[("Cargo.toml", "[package]\nname='x'\nversion='0.1.0'\n"), ("Cargo.lock", "")];

/// A fake `cargo` that prints what real cargo does for each subcommand.
fn fake_cargo(dir: &Path, clippy_json: &str, audit_json: &str, test_exit: i32) -> PathBuf {
    bin(
        dir,
        "cargo",
        &format!(
            r#"case "$1" in
  --version) echo "cargo 1.95.0 (abc 2026-01-01)";;
  clippy) if [ "$2" = "--version" ]; then echo "clippy 0.1.95 (abc)"; else echo '{clippy_json}'; fi;;
  audit) if [ "$2" = "--version" ]; then echo "cargo-audit-audit 0.23.0"; else echo '{audit_json}'; fi;;
  check) echo '{{"reason":"build-finished","success":true}}';;
  test) echo "test result" >&2; exit {test_exit};;
esac"#
        ),
    )
}

fn tool_flags(c: &Path) -> Vec<String> {
    ["cargo", "cargo-clippy", "cargo-audit"]
        .iter()
        .flat_map(|t| ["--tool".to_owned(), format!("{t}={}", c.display())])
        .collect()
}

#[test]
fn a_missing_tool_is_not_run_never_passed_for_every_adapter() {
    for (language, files, expected) in [
        ("rust", RUST_FILES, "rust.check"),
        ("typescript", &[("package.json", "{}")][..], "ts.tsc"),
        ("python", &[("requirements.txt", "")][..], "py.ruff"),
    ] {
        let env = Env::new();
        let pkg = env.pkg(files);
        let out = env.run(&args(&pkg, &["--language", language, "--allow-execute"]));
        assert_eq!(out.status.code(), Some(4), "{language}: {}", String::from_utf8_lossy(&out.stderr));
        let r = report(&out);
        assert_eq!(r["verdict"], "not_run", "{language}");
        let f = status_of(&r, expected);
        assert_eq!(f[0]["status"], "not_run", "{language}");
        assert!(f[0]["message"].as_str().unwrap().contains("not installed"), "{language}");
        // Not one control of a language profile passed because a tool was missing.
        assert!(status_of(&r, "cross.secrets")[0]["status"] == "not_run");
    }
}

#[test]
fn tools_that_run_package_code_need_explicit_permission() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    let cargo =
        fake_cargo(&env.tools(), "", r#"{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{}}"#, 0);
    let mut a = args(&pkg, &["--language", "rust"]);
    a.extend(tool_flags(&cargo));
    let r = report(&env.run(&a));
    for id in ["rust.check", "rust.clippy", "rust.test"] {
        let f = &status_of(&r, id)[0];
        assert_eq!(f["status"], "not_run", "{id}");
        assert!(f["message"].as_str().unwrap().contains("--allow-execute"), "{id}");
    }
    // The static one ran.
    assert_eq!(status_of(&r, "rust.audit")[0]["status"], "passed");
}

#[test]
fn a_tool_at_another_version_is_not_run() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    let old = bin(&env.tools(), "cargo", r#"echo "cargo-audit-audit 0.9.0""#);
    let mut a = args(&pkg, &["--language", "rust"]);
    a.extend(["--tool".into(), format!("cargo-audit={}", old.display())]);
    let r = report(&env.run(&a));
    let f = &status_of(&r, "rust.audit")[0];
    assert_eq!(f["status"], "not_run");
    assert!(f["message"].as_str().unwrap().contains("0.23.0"), "{f}");
}

#[test]
fn clean_tools_pass_and_the_tests_failing_fail() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    let clean = r#"{"reason":"build-finished","success":true}"#;
    let audit = r#"{"vulnerabilities":{"found":false,"count":0,"list":[]},"warnings":{}}"#;
    let cargo = fake_cargo(&env.tools(), clean, audit, 0);
    let gitleaks = bin(&env.tools(), "gitleaks", r#"case "$1" in version) echo 8.30.1;; *) echo '[]';; esac"#);
    let mut a = args(&pkg, &["--language", "rust", "--allow-execute"]);
    a.extend(tool_flags(&cargo));
    a.extend(["--tool".into(), format!("gitleaks={}", gitleaks.display())]);
    let out = env.run(&a);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stdout));
    let r = report(&out);
    assert_eq!(r["verdict"], "passed");
    assert_eq!(r["ruleset"]["id"], "brokspace-adapters");

    let failing = fake_cargo(&env.tools(), clean, audit, 101);
    let mut a = args(&pkg, &["--language", "rust", "--allow-execute"]);
    a.extend(tool_flags(&failing));
    a.extend(["--tool".into(), format!("gitleaks={}", gitleaks.display())]);
    let out = env.run(&a);
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    assert_eq!(status_of(&r, "rust.test.failed")[0]["status"], "failed");
}

#[test]
fn findings_are_normalized_with_stable_ids() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    let clippy = r#"{"reason":"compiler-message","message":{"level":"warning","message":"unneeded return","code":{"code":"clippy::needless_return"},"spans":[{"is_primary":true,"file_name":"src/main.rs","line_start":7}]}}"#;
    let audit = r#"{"vulnerabilities":{"found":true,"count":1,"list":[{"advisory":{"id":"RUSTSEC-2024-0001","title":"Bad","cvss":9.8},"package":{"name":"x","version":"1.0.0"}}]},"warnings":{}}"#;
    let cargo = fake_cargo(&env.tools(), clippy, audit, 0);
    let mut a = args(&pkg, &["--language", "rust", "--allow-execute"]);
    a.extend(tool_flags(&cargo));
    let out = env.run(&a);
    assert_eq!(out.status.code(), Some(1));
    let r = report(&out);
    let clippy = &status_of(&r, "rust.clippy.needless_return")[0];
    assert_eq!(
        (clippy["status"].as_str(), clippy["location"].as_str(), clippy["line"].as_u64()),
        (Some("failed"), Some("src/main.rs"), Some(7))
    );
    let audit = &status_of(&r, "rust.audit.RUSTSEC-2024-0001")[0];
    assert_eq!((audit["severity"].as_str(), audit["location"].as_str()), (Some("critical"), Some("Cargo.lock")));
    // The same report as SARIF has the result and the rule descriptors of the control.
    let mut sarif = a.clone();
    sarif[2] = "sarif".into();
    let s: Value = serde_json::from_slice(&env.run(&sarif).stdout).unwrap();
    let results = s["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|x| x["ruleId"] == "rust.audit.RUSTSEC-2024-0001"));
    assert!(s["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().iter().any(|x| x["id"] == "rust.audit"));
}

#[test]
fn garbage_output_and_a_silent_failure_are_errors_not_passes() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    let cargo = fake_cargo(&env.tools(), "", "this is not json", 0);
    let mut a = args(&pkg, &["--language", "rust"]);
    a.extend(tool_flags(&cargo));
    let r = report(&env.run(&a));
    assert_eq!(status_of(&r, "rust.audit")[0]["status"], "error");
    assert_eq!(r["verdict"], "error");
}

#[test]
fn a_slow_tool_is_stopped() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    let cargo = bin(
        &env.tools(),
        "cargo",
        r#"case "$2" in --version) echo "cargo-audit-audit 0.23.0";; *) while :; do :; done;; esac"#,
    );
    let mut a = args(&pkg, &["--language", "rust", "--timeout", "1"]);
    a.extend(["--tool".into(), format!("cargo-audit={}", cargo.display())]);
    let started = std::time::Instant::now();
    let r = report(&env.run(&a));
    assert!(started.elapsed().as_secs() < 20);
    let f = &status_of(&r, "rust.audit")[0];
    assert_eq!(f["status"], "error");
    assert!(f["message"].as_str().unwrap().contains("did not finish"));
}

#[test]
fn the_environment_of_a_tool_holds_no_secret_and_a_secret_found_is_never_printed() {
    let env = Env::new();
    let pkg = env.pkg(RUST_FILES);
    // A fake gitleaks that reports the value of SECRET_TOKEN if it can see it, as the "secret".
    let gitleaks = bin(
        &env.tools(),
        "gitleaks",
        r#"case "$1" in version) echo 8.30.1;; *) printf '[{"RuleID":"generic","Description":"seen %s","File":".env","StartLine":1,"Secret":"s3cr3t-value"}]' "$SECRET_TOKEN";; esac"#,
    );
    let mut a = args(&pkg, &["--language", "rust"]);
    a.extend(["--tool".into(), format!("gitleaks={}", gitleaks.display())]);
    let out = env.run(&a);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("hunter2-not-for-tools"), "the tool saw the caller's environment");
    assert!(!text.contains("s3cr3t-value"));
    let r = report(&out);
    assert_eq!(status_of(&r, "cross.secrets.generic")[0]["status"], "failed");
    // Naming the variable passes it on, explicitly.
    let mut b = a.clone();
    b.extend(["--pass-env".into(), "SECRET_TOKEN".into()]);
    let t2 = String::from_utf8_lossy(&env.run(&b).stdout).into_owned();
    assert!(t2.contains("seen hunter2"), "{t2}");
}

#[test]
fn public_registry_asks_for_lockfiles_and_no_install_scripts() {
    let env = Env::new();
    let pkg = env.pkg(&[(
        "package.json",
        r#"{"dependencies":{"left-pad":"^1.0.0"},"scripts":{"postinstall":"node x.js","test":"true"}}"#,
    )]);
    let r = report(&env.run(&args(&pkg, &["--language", "typescript", "--public-registry"])));
    assert_eq!(r["ruleset"]["profile"], "typescript-public-registry");
    assert_eq!(status_of(&r, "cross.lockfile.unpinned")[0]["status"], "failed");
    assert_eq!(status_of(&r, "cross.install-scripts.postinstall")[0]["status"], "failed");
    // Without the flag, those controls are not part of the report.
    let r = report(&env.run(&args(&pkg, &["--language", "typescript"])));
    assert!(status_of(&r, "cross.").iter().all(|f| f["ruleId"].as_str().unwrap().starts_with("cross.secrets")));

    let pkg = env.pkg(&[("requirements.txt", "requests\nflask==3.0.0\n# c\n"), ("setup.py", "")]);
    let r = report(&env.run(&args(&pkg, &["--language", "python", "--public-registry"])));
    let lock = status_of(&r, "cross.lockfile.unpinned");
    assert_eq!(lock.len(), 1);
    assert_eq!(lock[0]["line"], 1);
    assert_eq!(status_of(&r, "cross.install-scripts.setup-py")[0]["status"], "failed");

    let pkg2 = env.dir.path().join("pkg2");
    std::fs::create_dir_all(&pkg2).unwrap();
    std::fs::write(pkg2.join("Cargo.toml"), "[package]\nname='x'\nversion='0.1.0'\n").unwrap();
    let r = report(&env.run(&args(&pkg2, &["--language", "rust", "--public-registry"])));
    assert_eq!(status_of(&r, "cross.lockfile.unpinned")[0]["status"], "failed");
    std::fs::write(pkg2.join("Cargo.lock"), "").unwrap();
    std::fs::write(pkg2.join("build.rs"), "fn main(){}").unwrap();
    let r = report(&env.run(&args(&pkg2, &["--language", "rust", "--public-registry"])));
    assert_eq!(status_of(&r, "cross.lockfile")[0]["status"], "passed");
    assert_eq!(status_of(&r, "cross.install-scripts.build-rs")[0]["status"], "failed");
}

#[test]
fn the_language_is_detected_and_ambiguity_is_an_error() {
    let env = Env::new();
    let pkg = env.pkg(&[("Cargo.toml", ""), ("package.json", "{}")]);
    let out = env.run(&args(&pkg, &[]));
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("several languages"));
    let empty = env.dir.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert_eq!(env.run(&args(&empty, &[])).status.code(), Some(3));
    let out = env.run(&args(&pkg, &["--language", "cobol"]));
    assert_eq!(out.status.code(), Some(3));
}
