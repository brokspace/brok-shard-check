//! `brok-shard-check`: checks a shard package without running it.

mod attest_cmd;

use std::path::PathBuf;
use std::process::ExitCode;

use brok_shard_check::model::Verdict;
use brok_shard_check::model::{Provenance, Report};
use brok_shard_check::treehash::{self, Limits};
use brok_shard_check::{
    CHECKER_VERSION, CheckError, Options, PROFILE_DEFAULT, analyze, report_json, report_text, ruleset, sarif, sbom,
};
use clap::{Args, Parser, Subcommand, ValueEnum};

/// Reproducible checks for Brokspace shards. Nothing in the package is ever run.
///
/// Exit status of `check`: 0 passed, 1 failed, 3 error, 4 not run. 2 is a usage error.
#[derive(Debug, Parser)]
#[command(name = "brok-shard-check", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check a shard directory against a profile of the baseline ruleset.
    Check {
        /// The shard directory (the one with shard.json).
        path: PathBuf,
        /// `default` (valid package) or `public-registry` (what the public registry asks).
        #[arg(long, default_value = PROFILE_DEFAULT)]
        profile: String,
        /// `text` for a person, `json` for the Hub and tools, `sarif` for GitHub Code Scanning.
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        /// Write the report to this file instead of the standard output.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        provenance: Facts,
    },
    /// Check a skill folder (a SKILL.md and what it ships) against the skills ruleset. Scanning natural language is
    /// heuristic: `passed` means no configured pattern matched, not that the skill is safe.
    Skill {
        /// The skill folder.
        path: PathBuf,
        /// `default` or `public-registry`.
        #[arg(long, default_value = PROFILE_DEFAULT)]
        profile: String,
        /// `text`, `json` or `sarif`.
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        /// Write the report to this file instead of the standard output.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        provenance: Facts,
    },
    /// Print the software bill of materials of a shard (CycloneDX 1.6 JSON).
    Sbom {
        /// The shard directory.
        path: PathBuf,
        /// Write the BOM to this file instead of the standard output.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[command(flatten)]
        provenance: Facts,
    },
    /// Verify a Sigstore bundle (a GitHub Artifact Attestation) for an artifact, offline, against a pinned trust root.
    /// Exit status: 0 verified, 1 not verified, 3 error.
    VerifyAttestation(attest_cmd::VerifyArgs),
    /// Reproduce the Shard Hub's install verdict locally from the public `hub-policy` ruleset.
    /// Exit status: 0 allow, 5 warn, 1 deny, 6 the Hub's verdict in the input is not reproduced, 3 error.
    Policy(attest_cmd::PolicyArgs),
    /// Print the canonical tree digest of a directory (`tree-v1:sha256:...`).
    Digest {
        /// The directory.
        path: PathBuf,
    },
    /// List the rules of a profile.
    Rules {
        /// List the rules for skills instead of shards.
        #[arg(long)]
        skills: bool,
        /// The profile.
        #[arg(long, default_value = PROFILE_DEFAULT)]
        profile: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

/// What the caller knows about where the package came from. Repeated in reports, never verified here.
#[derive(Debug, Args)]
struct Facts {
    /// Digest of the published artifact: `sha256:` and 64 hex characters.
    #[arg(long)]
    artifact_digest: Option<String>,
    /// Source repository, `owner/name`.
    #[arg(long)]
    repository: Option<String>,
    /// Source commit (40 or 64 hex characters).
    #[arg(long)]
    commit: Option<String>,
    /// Release tag.
    #[arg(long)]
    tag: Option<String>,
}

impl From<Facts> for Provenance {
    fn from(facts: Facts) -> Self {
        Self {
            artifact_digest: facts.artifact_digest,
            repository: facts.repository,
            commit: facts.commit,
            tag: facts.tag,
        }
    }
}

fn emit(text: String, output: Option<&PathBuf>) -> Result<(), String> {
    match output {
        Some(path) => std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display())),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(3)
        }
    }
}

fn finish(report: &Report, format: Format, output: Option<&PathBuf>) -> Result<ExitCode, String> {
    let text = match format {
        Format::Text => report_text::render(report),
        Format::Json => report_json::render(report),
        Format::Sarif => sarif::render(report),
    };
    emit(text, output)?;
    Ok(ExitCode::from(match report.verdict {
        Verdict::Passed => 0,
        Verdict::Failed => 1,
        Verdict::Error => 3,
        Verdict::NotRun => 4,
    }))
}

fn run(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Check { path, profile, format, output, provenance } => {
            let options = Options { profile, provenance: provenance.into(), ..Options::default() };
            let report = analyze(&path, &options).map_err(|e| e.to_string())?.report;
            finish(&report, format, output.as_ref())
        }
        Command::Skill { path, profile, format, output, provenance } => {
            let options = Options { profile, provenance: provenance.into(), ..Options::default() };
            let report = brok_shard_check::skills::check_skill(&path, &options).map_err(|e| e.to_string())?;
            finish(&report, format, output.as_ref())
        }
        Command::Sbom { path, output, provenance } => {
            let options = Options { provenance: provenance.into(), ..Options::default() };
            let analysis = analyze(&path, &options).map_err(|e| e.to_string())?;
            let manifest = analysis.manifest.ok_or_else(|| CheckError::NoManifest.to_string())?;
            let bom = sbom::to_value(
                &manifest,
                analysis.report.subject.tree_digest.as_deref(),
                &options.provenance,
                CHECKER_VERSION,
            );
            emit(sbom::render(&bom), output.as_ref())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::VerifyAttestation(args) => attest_cmd::verify(args),
        Command::Policy(args) => attest_cmd::policy(args),
        Command::Digest { path } => {
            let digest = treehash::hash_dir(&path, &Limits::default()).map_err(|e| e.to_string())?;
            println!("{digest}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules { skills, profile } => {
            let set = if skills { ruleset::skills() } else { ruleset::baseline() };
            let rules = set.rules_of(&profile).ok_or_else(|| format!("unknown profile `{profile}`"))?;
            println!("{} {} | profile {profile}", set.id, set.version);
            for rule in rules {
                println!("{:<28} {:<8} {}", rule.id, rule.severity.as_str(), rule.title);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
