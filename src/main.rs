//! `brok-shard-check`: checks a shard package without running it.

use std::path::PathBuf;
use std::process::ExitCode;

use brok_shard_check::model::Verdict;
use brok_shard_check::treehash::{self, Limits};
use brok_shard_check::{Options, PROFILE_DEFAULT, check, report_text, ruleset};
use clap::{Parser, Subcommand};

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
    },
    /// Print the canonical tree digest of a directory (`tree-v1:sha256:...`).
    Digest {
        /// The directory.
        path: PathBuf,
    },
    /// List the rules of a profile.
    Rules {
        /// The profile.
        #[arg(long, default_value = PROFILE_DEFAULT)]
        profile: String,
    },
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

fn run(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Check { path, profile } => {
            let options = Options { profile, ..Options::default() };
            let report = check(&path, &options).map_err(|e| e.to_string())?;
            print!("{}", report_text::render(&report));
            Ok(ExitCode::from(match report.verdict {
                Verdict::Passed => 0,
                Verdict::Failed => 1,
                Verdict::Error => 3,
                Verdict::NotRun => 4,
            }))
        }
        Command::Digest { path } => {
            let digest = treehash::hash_dir(&path, &Limits::default()).map_err(|e| e.to_string())?;
            println!("{digest}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules { profile } => {
            let set = ruleset::baseline();
            let rules = set.rules_of(&profile).ok_or_else(|| format!("unknown profile `{profile}`"))?;
            println!("{} {} | profile {profile}", set.id, set.version);
            for rule in rules {
                println!("{:<24} {:<8} {}", rule.id, rule.severity.as_str(), rule.title);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
