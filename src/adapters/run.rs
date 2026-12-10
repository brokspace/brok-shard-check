//! Finding, pinning and running an external tool: never through a shell, never an unpinned version, in a scrubbed
//! environment, with a time limit and an output limit.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const POLICY: &str = include_str!("../../rulesets/tools.json");

/// What version a tool must have.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pin {
    /// Exactly this version.
    pub exact: Option<String>,
    /// This version or a newer one.
    pub min: Option<String>,
}

/// One tool of the table.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    /// The program to start (a file name looked up in `PATH`, never a path from the package).
    pub program: String,
    /// Arguments that select the tool when the program is shared (`cargo` + `audit`).
    #[serde(default)]
    pub prefix_args: Vec<String>,
    /// Arguments that print the version.
    pub version_args: Vec<String>,
    /// The pinned version.
    pub pin: Pin,
    /// Optional SHA-256 of the executable file, per platform.
    #[serde(default)]
    pub sha256: BTreeMap<String, String>,
}

/// The table of tools and their pins.
#[derive(Debug, Clone, Deserialize)]
pub struct Tools {
    /// Id of the table.
    pub id: String,
    /// Its version.
    pub version: String,
    /// By tool id.
    pub tools: BTreeMap<String, Tool>,
}

impl Tools {
    /// The table that ships with the checker.
    pub fn bundled() -> &'static Self {
        static TOOLS: OnceLock<Tools> = OnceLock::new();
        TOOLS.get_or_init(|| serde_json::from_str(POLICY).expect("rulesets/tools.json is valid (tested)"))
    }

    /// A table from a file the caller controls (never one that comes from the package).
    pub fn from_json(json: &str) -> Result<Self, String> {
        let tools: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        for (id, tool) in &tools.tools {
            if tool.pin.exact.is_none() && tool.pin.min.is_none() {
                return Err(format!("tool `{id}` has no pin: give `exact` or `min`"));
            }
            for v in [&tool.pin.exact, &tool.pin.min].into_iter().flatten() {
                Version::parse(v).map_err(|_| format!("tool `{id}`: `{v}` is not a version"))?;
            }
        }
        Ok(tools)
    }
}

/// Why a tool cannot be used. Becomes the reason of a `not_run` control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// Not on `PATH` (and not given with `--tool`).
    Missing(String),
    /// Found, at another version than the pin.
    Version {
        /// The tool.
        tool: String,
        /// What it reports.
        found: String,
        /// What is pinned.
        wanted: String,
    },
    /// The executable file is not the pinned one.
    Digest {
        /// The tool.
        tool: String,
    },
    /// It could not tell its version.
    Unknown(String),
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(tool) => write!(f, "{tool} is not installed"),
            Self::Version { tool, found, wanted } => {
                write!(f, "{tool} {found} is installed, but this checker only runs {wanted} (pinned)")
            }
            Self::Digest { tool } => write!(f, "the {tool} executable is not the pinned one (SHA-256 differs)"),
            Self::Unknown(tool) => {
                write!(f, "{tool} did not report a version, so it cannot be checked against its pin")
            }
        }
    }
}

/// A tool ready to run.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// The executable.
    pub program: PathBuf,
    /// Arguments to put before the control's own.
    pub prefix_args: Vec<String>,
    /// The version it reported.
    pub version: String,
}

/// How a tool was run.
#[derive(Debug)]
pub struct Output {
    /// Exit code; `None` when it was killed or did not start.
    pub code: Option<i32>,
    /// Standard output, up to the limit.
    pub stdout: Vec<u8>,
    /// The last part of standard error, for the message of an error.
    pub stderr_tail: String,
    /// Output beyond the limit was dropped.
    pub truncated: bool,
    /// The time limit was reached and the tool was killed.
    pub timed_out: bool,
}

/// The environment a tool gets: only what it needs to find itself. Nothing else of the caller's environment (tokens,
/// keys, `GITHUB_*`) is passed on, unless the caller names it.
const ALLOWED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "RUSTUP_TOOLCHAIN",
    "NODE_PATH",
    "VIRTUAL_ENV",
    "PYTHONPATH",
];

/// The platform key of a digest pin, for example `linux-x86_64`.
pub fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// A program by file name in the absolute directories of `PATH`. A relative `PATH` entry (the empty one, `.`) is
/// ignored: the package directory is never searched.
pub fn which(program: &str) -> Option<PathBuf> {
    if program.contains(['/', '\\']) {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
        for name in [program.to_owned(), format!("{program}.exe")] {
            let candidate = dir.join(name);
            if candidate.is_file() && is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata().is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(_: &Path) -> bool {
    true
}

fn version_in(text: &str) -> Option<Version> {
    static VERSION: OnceLock<Regex> = OnceLock::new();
    let re = VERSION.get_or_init(|| Regex::new(r"(\d+)\.(\d+)\.(\d+)").expect("valid"));
    re.captures_iter(text).find_map(|c| Version::parse(&format!("{}.{}.{}", &c[1], &c[2], &c[3])).ok())
}

/// Finds `id` of the table, checks its pin and returns it ready to run. `override_path` (from `--tool id=PATH`) names
/// the executable instead of looking it up.
pub fn resolve(id: &str, table: &Tools, override_path: Option<&Path>, scratch: &Path) -> Result<Resolved, Unavailable> {
    let tool = table.tools.get(id).ok_or_else(|| Unavailable::Unknown(id.to_owned()))?;
    let program = match override_path {
        Some(path) if path.is_absolute() && path.is_file() => path.to_owned(),
        Some(_) => return Err(Unavailable::Missing(id.to_owned())),
        None => which(&tool.program).ok_or_else(|| Unavailable::Missing(id.to_owned()))?,
    };
    if let Some(want) = tool.sha256.get(&platform()) {
        let real = program.canonicalize().unwrap_or_else(|_| program.clone());
        let found = std::fs::read(&real).map(|bytes| hex::encode(Sha256::digest(bytes))).unwrap_or_default();
        if !found.eq_ignore_ascii_case(want) {
            return Err(Unavailable::Digest { tool: id.to_owned() });
        }
    }
    let probe = run(&program, &tool.version_args, scratch, Duration::from_secs(20), 64 * 1024, &[]);
    let text = format!("{}\n{}", String::from_utf8_lossy(&probe.stdout), probe.stderr_tail);
    if probe.code != Some(0) {
        return Err(Unavailable::Missing(id.to_owned()));
    }
    let found = version_in(&text).ok_or_else(|| Unavailable::Unknown(id.to_owned()))?;
    let parse = |v: &str| Version::parse(v).expect("validated when the table was read");
    let ok = match (&tool.pin.exact, &tool.pin.min) {
        (Some(exact), _) => found == parse(exact),
        (None, Some(min)) => found >= parse(min),
        (None, None) => false,
    };
    if !ok {
        let wanted = match (&tool.pin.exact, &tool.pin.min) {
            (Some(exact), _) => exact.clone(),
            (None, Some(min)) => format!("{min} or newer"),
            (None, None) => "a pinned version".to_owned(),
        };
        return Err(Unavailable::Version { tool: id.to_owned(), found: found.to_string(), wanted });
    }
    Ok(Resolved { program, prefix_args: tool.prefix_args.clone(), version: found.to_string() })
}

/// Runs `program` without a shell, in `cwd`, with a scrubbed environment (plus `extra_env`), killing it after `limit`
/// and keeping at most `max_output` bytes of standard output.
pub fn run(
    program: &Path,
    args: &[String],
    cwd: &Path,
    limit: Duration,
    max_output: usize,
    extra_env: &[(String, String)],
) -> Output {
    let mut command = Command::new(program);
    command.args(args).current_dir(cwd).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for name in ALLOWED_ENV {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    for (name, value) in extra_env {
        command.env(name, value);
    }
    let failed = |reason: String| Output {
        code: None,
        stdout: Vec::new(),
        stderr_tail: reason,
        truncated: false,
        timed_out: false,
    };
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return failed(format!("could not start: {e}")),
    };
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let (mut kept, mut buf, mut truncated) = (Vec::new(), [0u8; 16 * 1024], false);
        loop {
            match out.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = max_output.saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..n.min(room)]);
                    truncated |= n > room;
                }
            }
        }
        (kept, truncated)
    });
    let err_reader = std::thread::spawn(move || {
        let (mut tail, mut buf) = (Vec::<u8>::new(), [0u8; 8 * 1024]);
        loop {
            match err.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    tail.extend_from_slice(&buf[..n]);
                    if tail.len() > 4096 {
                        tail.drain(..tail.len() - 4096);
                    }
                }
            }
        }
        String::from_utf8_lossy(&tail).into_owned()
    });
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= limit => {
                timed_out = true;
                let _ = child.kill();
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break None,
        }
    };
    let (stdout, truncated) = reader.join().unwrap_or_default();
    let stderr_tail = err_reader.join().unwrap_or_default();
    Output { code: status.and_then(|s| s.code()), stdout, stderr_tail, truncated, timed_out }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundled_table_reads() {
        let tools = Tools::bundled();
        assert!(tools.tools.len() >= 10);
        for tool in tools.tools.values() {
            assert!(tool.pin.exact.is_some() || tool.pin.min.is_some());
        }
        assert!(
            Tools::from_json(r#"{"id":"x","version":"1","tools":{"a":{"program":"a","versionArgs":[],"pin":{}}}}"#)
                .is_err()
        );
    }

    #[test]
    fn versions_are_read_out_of_prose() {
        assert_eq!(version_in("ruff 0.17.7").unwrap().to_string(), "0.17.7");
        assert_eq!(version_in("Version 7.0.2").unwrap().to_string(), "7.0.2");
        assert_eq!(version_in("cargo 1.95.0 (abc 2026-01-01)").unwrap().to_string(), "1.95.0");
        assert!(version_in("no version").is_none());
    }

    #[test]
    fn a_relative_path_entry_is_never_searched() {
        assert!(which("./x").is_none());
        assert!(which("a/b").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_pinned_digest_must_match_the_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("t");
        std::fs::write(&tool, "#!/bin/sh\necho 'tool 1.2.3'\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let digest = hex::encode(Sha256::digest(std::fs::read(&tool).unwrap()));
        let table = |sha: &str| {
            Tools::from_json(&format!(
                r#"{{"id":"t","version":"1","tools":{{"t":{{"program":"t","versionArgs":["--version"],"pin":{{"exact":"1.2.3"}},"sha256":{{"{}":"{sha}"}}}}}}}}"#,
                platform()
            ))
            .unwrap()
        };
        assert_eq!(resolve("t", &table(&digest), Some(&tool), dir.path()).unwrap().version, "1.2.3");
        let wrong = "0".repeat(64);
        assert!(matches!(resolve("t", &table(&wrong), Some(&tool), dir.path()), Err(Unavailable::Digest { .. })));
        // A relative override is never used.
        assert!(matches!(
            resolve("t", &table(&digest), Some(Path::new("t")), dir.path()),
            Err(Unavailable::Missing(_))
        ));
    }
}
