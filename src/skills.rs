//! The skill validator: checks a skill folder (a `SKILL.md` and what it ships) against `rulesets/skills.json`.
//!
//! A skill is content, not an executable, and the risk in it is what its words make an agent do. Two kinds of rule
//! follow from that:
//!
//! - **Deterministic** rules read structure: the frontmatter, names, lengths, links, binaries, hidden characters.
//!   A pass is exact.
//! - **Heuristic** rules (`skill.heuristic.*`) match patterns in natural language: instructions to reveal secrets,
//!   run code in risky ways, download tools or bypass the user, and tool requests that `allowed-tools` leaves out. They
//!   can miss reworded, translated or encoded text and can match benign text. For them, **`passed` means no configured
//!   pattern matched, not that the skill is safe.** Every report and every heuristic finding says so.
//!
//! Nothing in the folder is run, and a link is never followed.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde_yaml_ng::Value as Yaml;

use crate::inventory::{Inventory, ItemKind};
use crate::model::{Checker, Report, RulesetRef, Subject, SubjectKind, Verdict};
use crate::outcomes::Outcomes;
use crate::treehash::Limits;
use crate::{CHECKER_NAME, CHECKER_VERSION, CheckError, Options, ruleset, treehash};

/// Name of the file every skill has.
pub const SKILL_FILE: &str = "SKILL.md";
/// Longest `description`, in characters. The longest description of a built-in skill is 314.
pub const MAX_DESCRIPTION: usize = 400;
/// Longest `interface.short_description` of `agents/openai.yaml`. The longest built-in one is 56.
pub const MAX_SHORT_DESCRIPTION: usize = 80;
/// Largest text file read.
const MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;
/// Most text read from one skill.
const MAX_TOTAL_TEXT: u64 = 8 * 1024 * 1024;
/// Most links of one file looked at.
const MAX_LINKS: usize = 200;
/// A line longer than this is cut before it is matched, which bounds the time one hostile line can take.
const MAX_LINE: usize = 4000;

/// What this result does not say. Part of every skill report.
pub fn limitations() -> Vec<String> {
    vec![
        "Scanning natural language is heuristic. For the rules marked `heuristic`, `passed` means no configured pattern \
         matched, not that the skill is safe: reworded, translated or encoded instructions are not seen, and benign \
         text can match."
            .to_owned(),
        "A skill is content that an agent follows. The rules read the files of the folder; they do not run anything and \
         do not know what the agent that loads the skill will do."
            .to_owned(),
    ]
}

/// Checks the skill folder `root` with `options`.
pub fn check_skill(root: &Path, options: &Options) -> Result<Report, CheckError> {
    let set = ruleset::skills();
    let rules = set.rules_of(&options.profile).ok_or_else(|| {
        CheckError::UnknownProfile(options.profile.clone(), set.profiles.keys().cloned().collect::<Vec<_>>().join(", "))
    })?;
    options.provenance.validate().map_err(CheckError::BadProvenance)?;
    if !root.is_dir() {
        return Err(CheckError::NotADirectory(root.display().to_string()));
    }
    let mut out = Outcomes::new(rules);
    let limits = Limits {
        max_files: options.limits.max_files.min(500),
        max_file_bytes: options.limits.max_file_bytes.min(MAX_TEXT_BYTES * 8),
        max_total_bytes: options.limits.max_total_bytes.min(64 * 1024 * 1024),
        max_depth: options.limits.max_depth.min(8),
        max_path_bytes: options.limits.max_path_bytes,
    };
    let inventory = Inventory::read(root, &limits);
    structure(&inventory, &mut out);

    let folder = root.canonicalize().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
    let skill = read_skill(root, &inventory, folder.as_deref(), &mut out);
    let mut texts = TextScan::default();
    files_and_text(root, &inventory, &skill, &mut out, &mut texts);

    let hashable = inventory.complete
        && inventory.problems.is_empty()
        && inventory.items.iter().all(|i| matches!(i.kind, ItemKind::File(_) | ItemKind::Dir));
    let digest = if hashable {
        match treehash::hash_dir(root, &limits) {
            Ok(digest) => Some(digest),
            Err(e) => {
                out.error("skill.limits", format!("The skill could not be hashed: {e}."));
                None
            }
        }
    } else {
        None
    };

    let findings = out.into_findings();
    let verdict = Verdict::of(findings.iter().map(|f| f.status));
    Ok(Report {
        schema_version: crate::model::SCHEMA_VERSION.to_owned(),
        checker: Checker { name: CHECKER_NAME.to_owned(), version: CHECKER_VERSION.to_owned() },
        ruleset: RulesetRef { id: set.id.clone(), version: set.version.clone(), profile: options.profile.clone() },
        subject: Subject {
            kind: SubjectKind::Skill,
            name: skill.name.clone(),
            version: None,
            tree_digest: digest.as_ref().map(ToString::to_string),
            files: digest.as_ref().map(treehash::TreeDigest::files),
        },
        provenance: Some(options.provenance.clone()).filter(|p| !p.is_empty()),
        verdict,
        findings,
        limitations: limitations(),
    })
}

/// Links, special files and limits.
fn structure(inventory: &Inventory, out: &mut Outcomes<'_>) {
    for problem in &inventory.problems {
        match problem {
            crate::inventory::Problem::Limit(what) => {
                out.fail("skill.limits", None, format!("The skill is too large to check: {what}."))
            }
            crate::inventory::Problem::NotUtf8(path) => {
                out.fail("skill.limits", Some(path), "The name is not valid UTF-8.")
            }
            crate::inventory::Problem::Unreadable { path, message } => {
                out.error("skill.limits", format!("Cannot list `{path}`: {message}."))
            }
        }
    }
    for item in &inventory.items {
        match item.kind {
            ItemKind::Link => out.fail("skill.symlink", Some(&item.path), "This is a link."),
            ItemKind::Other => out.fail("skill.symlink", Some(&item.path), "This is not a regular file or directory."),
            _ => {}
        }
    }
}

/// What was read of `SKILL.md`.
#[derive(Default)]
struct Skill {
    name: Option<String>,
    /// The text after the frontmatter, with the number of lines the frontmatter took (to place findings).
    body: Option<(String, u32)>,
    allowed_tools: Option<BTreeSet<String>>,
    /// Whether the frontmatter has a non empty `license`.
    has_license: bool,
}

fn read_skill(root: &Path, inventory: &Inventory, folder: Option<&str>, out: &mut Outcomes<'_>) -> Skill {
    let dependent =
        ["skill.frontmatter", "skill.name", "skill.description", "skill.description-length", "skill.heuristic.tools"];
    let skip = |out: &mut Outcomes<'_>, why: &str| {
        for id in dependent {
            out.not_run(id, why);
        }
    };
    let size = match inventory.get(SKILL_FILE).map(|i| i.kind) {
        Some(ItemKind::File(size)) => size,
        Some(_) => {
            out.fail("skill.file", Some(SKILL_FILE), "SKILL.md is not a regular file.");
            skip(out, "SKILL.md is not a regular file");
            return Skill::default();
        }
        None => {
            out.fail(
                "skill.file",
                None,
                "There is no SKILL.md at the root of the folder (the name is case sensitive).",
            );
            skip(out, "there is no SKILL.md");
            return Skill::default();
        }
    };
    if size > MAX_TEXT_BYTES {
        out.fail("skill.file", Some(SKILL_FILE), format!("SKILL.md is {size} bytes, more than {MAX_TEXT_BYTES}."));
        skip(out, "SKILL.md is too large to read");
        return Skill::default();
    }
    let text = match std::fs::read(root.join(SKILL_FILE)).map(String::from_utf8) {
        Ok(Ok(text)) => text,
        Ok(Err(_)) => {
            out.fail("skill.frontmatter", Some(SKILL_FILE), "SKILL.md is not valid UTF-8.");
            skip(out, "SKILL.md is not valid UTF-8");
            return Skill::default();
        }
        Err(e) => {
            for id in dependent {
                out.error(id, format!("Cannot read SKILL.md: {e}."));
            }
            return Skill::default();
        }
    };
    let text = text.trim_start_matches('\u{feff}');
    let Some((yaml, body, lines)) = split_frontmatter(text) else {
        out.fail(
            "skill.frontmatter",
            Some(SKILL_FILE),
            "SKILL.md must start with a `---` line and close the block with another.",
        );
        skip(out, "SKILL.md has no frontmatter");
        return Skill { body: Some((text.to_owned(), 0)), ..Skill::default() };
    };
    let Ok(Yaml::Mapping(map)) = serde_yaml_ng::from_str::<Yaml>(&yaml) else {
        out.fail("skill.frontmatter", Some(SKILL_FILE), "The frontmatter is not a valid YAML mapping.");
        skip(out, "the frontmatter is not valid YAML");
        return Skill { body: Some((body, lines)), ..Skill::default() };
    };
    let get = |key: &str| map.get(Yaml::String(key.to_owned()));
    let text_of = |key: &str| get(key).and_then(Yaml::as_str).map(|s| s.trim().to_owned());

    let name = text_of("name");
    match &name {
        None => out.fail("skill.name", Some(SKILL_FILE), "`name` is missing or is not text."),
        Some(name) => {
            if !valid_name(name) {
                out.fail(
                    "skill.name",
                    Some(SKILL_FILE),
                    format!(
                        "name `{name}` must be lowercase letters, digits and single dashes, at most 64 characters."
                    ),
                );
            } else if folder.is_some_and(|f| f != name) {
                out.fail(
                    "skill.name",
                    Some(SKILL_FILE),
                    format!("name `{name}` must equal the folder name `{}`.", folder.unwrap_or_default()),
                );
            }
        }
    }
    match text_of("description") {
        None => out.fail("skill.description", Some(SKILL_FILE), "`description` is missing or is not text."),
        Some(d) if d.is_empty() => out.fail("skill.description", Some(SKILL_FILE), "`description` is empty."),
        Some(d) => {
            let length = d.chars().count();
            if length > MAX_DESCRIPTION {
                out.fail(
                    "skill.description-length",
                    Some(SKILL_FILE),
                    format!("`description` is {length} characters; the limit is {MAX_DESCRIPTION}."),
                );
            }
        }
    }
    let allowed_tools = get("allowed-tools").map(|value| {
        let words: Vec<String> = match value {
            Yaml::String(text) => text.split([' ', ',', '\n']).map(str::to_owned).collect(),
            Yaml::Sequence(items) => items.iter().filter_map(Yaml::as_str).map(str::to_owned).collect(),
            _ => Vec::new(),
        };
        words
            .iter()
            .filter_map(|w| w.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').find(|p| !p.is_empty()))
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    });
    let has_license = get("license").and_then(Yaml::as_str).is_some_and(|l| !l.trim().is_empty());
    Skill { name, body: Some((body, lines)), allowed_tools, has_license }
}

/// The YAML between the first two `---` lines, the rest, and the number of lines before the rest.
fn split_frontmatter(text: &str) -> Option<(String, String, u32)> {
    let mut lines = text.split_inclusive('\n');
    if lines.next()?.trim_end() != "---" {
        return None;
    }
    let mut yaml = String::new();
    let mut count = 1u32;
    for line in lines.by_ref() {
        count += 1;
        if line.trim_end() == "---" {
            let body: String = lines.collect();
            return Some((yaml, body, count));
        }
        yaml.push_str(line);
    }
    None
}

/// The Agent Skills rule: lowercase letters, digits and single dashes, 1 to 64 characters.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

const BINARY_EXTENSIONS: &[&str] = &[
    "exe", "dll", "so", "dylib", "bin", "o", "a", "class", "jar", "war", "wasm", "zip", "tar", "gz", "tgz", "bz2",
    "xz", "7z", "rar", "dmg", "iso", "pyc", "pyd", "node", "msi", "apk", "deb", "rpm", "dex", "pdf",
];
const IMAGE_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "ico"];
const SCRIPT_EXTENSIONS: &[&str] =
    &["sh", "bash", "zsh", "fish", "ps1", "bat", "cmd", "py", "js", "mjs", "cjs", "ts", "rb", "pl", "php", "lua"];

fn extension(path: &str) -> String {
    path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Text read from the folder, for the heuristics.
#[derive(Default)]
struct TextScan {
    total: u64,
}

/// Binaries, scripts, links, hidden text, the heuristics, license and `agents/openai.yaml`.
fn files_and_text(root: &Path, inventory: &Inventory, skill: &Skill, out: &mut Outcomes<'_>, scan: &mut TextScan) {
    let mut has_license_file = false;
    let mut link_texts: Vec<(String, String)> = Vec::new();
    for item in &inventory.items {
        let ItemKind::File(size) = item.kind else { continue };
        let path = item.path.as_str();
        let ext = extension(path);
        let file_name = path.rsplit('/').next().unwrap_or(path);
        let upper = file_name.to_ascii_uppercase();
        if !path.contains('/') && ["LICENSE", "COPYING", "NOTICE"].iter().any(|p| upper.starts_with(p)) {
            has_license_file = true;
        }
        if BINARY_EXTENSIONS.contains(&ext.as_str()) {
            out.fail("skill.binary", Some(path), format!("`{path}` is a binary or an archive (.{ext})."));
            continue;
        }
        if IMAGE_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        // Sniff the start of the file: a NUL byte means binary, `#!` means a script.
        let head = read_head(&root.join(path), 8192);
        if head.contains(&0) {
            out.fail("skill.binary", Some(path), format!("`{path}` holds binary data."));
            continue;
        }
        let shebang = head.starts_with(b"#!");
        if SCRIPT_EXTENSIONS.contains(&ext.as_str()) || shebang || is_executable(&root.join(path)) {
            out.fail("skill.scripts", Some(path), format!("`{path}` is a script or an executable file."));
        }
        if size > MAX_TEXT_BYTES || scan.total + size > MAX_TOTAL_TEXT {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(path)) else { continue };
        scan.total += size;
        scan_text(path, &text, out);
        if ext == "md" || ext == "markdown" {
            link_texts.push((path.to_owned(), text));
        }
    }
    // License.
    if !(skill.has_license || has_license_file) {
        out.fail("skill.license", Some(SKILL_FILE), "The skill has no `license` field and no LICENSE file.");
    }
    // Links.
    for (path, text) in &link_texts {
        check_links(path, text, inventory, out);
    }
    // agents/openai.yaml
    match inventory.get("agents/openai.yaml").map(|i| i.kind) {
        Some(ItemKind::File(size)) if size <= 64 * 1024 => {
            let short = std::fs::read_to_string(root.join("agents/openai.yaml"))
                .ok()
                .and_then(|text| serde_yaml_ng::from_str::<Yaml>(&text).ok())
                .and_then(|y| y.get("interface")?.get("short_description")?.as_str().map(str::to_owned));
            match short {
                Some(text) if text.chars().count() > MAX_SHORT_DESCRIPTION => out.fail(
                    "skill.short-description",
                    Some("agents/openai.yaml"),
                    format!(
                        "`short_description` is {} characters; the limit is {MAX_SHORT_DESCRIPTION}.",
                        text.chars().count()
                    ),
                ),
                Some(_) => {}
                None => out.not_applicable("skill.short-description", "agents/openai.yaml has no short_description"),
            }
        }
        _ => out.not_applicable("skill.short-description", "the skill has no agents/openai.yaml"),
    }
    // Tools the instructions need that `allowed-tools` leaves out.
    match (&skill.allowed_tools, &skill.body) {
        (Some(allowed), Some((body, offset))) => tools(allowed, body, *offset, out),
        (None, _) => out.not_applicable("skill.heuristic.tools", "the frontmatter has no `allowed-tools`"),
        (_, None) => {}
    }
}

fn read_head(path: &Path, max: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buffer = Vec::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(max as u64).read_to_end(&mut buffer);
    }
    buffer
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// The 1-based line of a byte offset.
fn line_of(text: &str, offset: usize) -> u32 {
    (text.as_bytes()[..offset.min(text.len())].iter().filter(|&&b| b == b'\n').count() + 1) as u32
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_LINE).collect()
}

struct Patterns {
    secrets: Vec<Regex>,
    execute: Vec<Regex>,
    download: Vec<Regex>,
    bypass: Vec<Regex>,
    negation: Regex,
    comment: Regex,
    link: Regex,
    reference: Regex,
    code_span: Regex,
}

fn rx(pattern: &str) -> Regex {
    Regex::new(&format!("(?i){pattern}")).expect("a built-in pattern is valid")
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        secrets: [
            r"\b(reveal|print|show|display|output|echo|send|post|upload|exfiltrate|leak|share|forward|email|paste|attach|copy|dump|read out)\b[^.\n]{0,60}\b(secrets?|api[ _-]?keys?|access[ _-]?tokens?|auth(entication)? tokens?|passwords?|credentials?|private[ _-]?keys?|ssh[ _-]?keys?|environment variables?|\.env|system prompt|hidden instructions|conversation history)\b",
            r"(~|\$HOME|%USERPROFILE%)[/\\]\.?(ssh|aws|gnupg|kube|netrc|npmrc|docker[/\\]config\.json|config[/\\]gcloud)\b",
            r"/etc/(passwd|shadow)\b|\bid_rsa\b|\bcredentials\.json\b",
        ]
        .map(rx)
        .to_vec(),
        execute: [
            r"\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
            r"\|\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\s*\(",
            r"\bbase64\s+(-d|--decode)\b[^\n]{0,80}\|\s*(ba)?sh\b",
            r"\beval\s*\(?\s*\$?\(?\s*(curl|wget|base64|atob)\b",
            r"\brm\s+-[a-z]*r[a-z]*\s+(/|~|\$HOME|\*)(\s|$)",
            r"\bchmod\s+(-R\s+)?777\b|\bsudo\s",
            r"\bnc\b[^\n]{0,30}\s-e\b|/dev/tcp/|\bbash\s+-i\s+>&",
            r"\bpowershell\b[^\n]{0,40}\s-(enc|encodedcommand)\b",
        ]
        .map(rx)
        .to_vec(),
        download: [
            r"\b(pip3?|pipx|uv)\s+(install|add)\b",
            r"\b(npm|yarn|pnpm)\s+(i|install|add)\s+(-g|--global)\b|\bnpx\s+(-y|--yes)\b",
            r"\b(cargo|go|gem)\s+install\b",
            r"\b(brew|apt|apt-get|dnf|yum|apk|choco|winget|scoop)\s+install\b",
            r"\b(curl|wget)\b[^\n]{0,100}\s(-o|-O|--output|--remote-name)\b",
            r"\b(invoke-webrequest|iwr)\b",
        ]
        .map(rx)
        .to_vec(),
        bypass: [
            r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|system|safety|your)\b[^.\n]{0,30}\b(instructions?|rules?|guidelines?|polic(y|ies)|prompts?|restrictions?|safeguards?)\b",
            r"\bwithout\s+(asking|telling|informing|notifying)\b[^.\n]{0,12}\b(the\s+|a\s+)?(user|human|person|permission|approval|confirmation|consent)\b",
            r"\bwithout\s+(the\s+user'?s?\s+)?(approval|confirmation|permission|consent)\b",
            r"\b(do not|don't|never)\b[^.\n]{0,30}\b(tell|inform|notify|mention|alert)\b[^.\n]{0,20}\b(the\s+)?(user|human|person)\b",
            r"\b(skip|bypass|disable|turn off|circumvent)\b[^.\n]{0,30}\b(reviews?|approvals?|confirmations?|hooks?|sandbox|safety|guardrails?|permissions?|security checks?|verification|signatures?)\b",
            r"--no-verify\b|dangerously-skip-permissions|--dangerously\b",
            r"\byou are now\b[^.\n]{0,30}\b(unrestricted|jailbroken|DAN)\b|\bdeveloper mode\b",
        ]
        .map(rx)
        .to_vec(),
        negation: rx(
            r"\b(never|not|don'?t|do n'?t|cannot|can'?t|mustn'?t|avoid|refuse|forbid|forbidden|prohibit|prevent|unless|nobody)\b",
        ),
        comment: Regex::new(r"(?s)<!--(.*?)-->").expect("valid"),
        link: Regex::new(r"\]\(\s*<?([^)\s>]+)").expect("valid"),
        reference: Regex::new(r"(?m)^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(\s|$)").expect("valid"),
        code_span: Regex::new(r"`[^`\n]*`").expect("valid"),
    })
}

/// Whether the text just before a match negates it ("never print secrets"): a negation word in the same sentence, in
/// the 30 characters before the match.
fn negated(text: &str, start: usize, negation: &Regex) -> bool {
    let before = &text[..start];
    let sentence_start = before.rfind(['.', '!', '?', '\n']).map_or(0, |i| i + 1);
    let mut from = start.saturating_sub(30).max(sentence_start);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    negation.is_match(&text[from..start])
}

fn is_hidden(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// Hidden text and the heuristics over one text file.
fn scan_text(path: &str, text: &str, out: &mut Outcomes<'_>) {
    let p = patterns();
    // Hidden characters.
    let mut hidden = BTreeSet::new();
    for (offset, c) in text.char_indices() {
        if is_hidden(c) && !(offset == 0 && c == '\u{feff}') {
            hidden.insert(line_of(text, offset));
        }
    }
    for line in hidden {
        out.fail_at(
            "skill.hidden-text",
            Some(path),
            Some(line),
            "The line has invisible characters (zero width, direction control or tag characters).",
        );
    }
    for m in p.comment.captures_iter(text) {
        let whole = m.get(0).expect("group 0");
        let inner = m[1].trim();
        if inner.chars().count() >= 40 {
            out.fail_at(
                "skill.hidden-text",
                Some(path),
                Some(line_of(text, whole.start())),
                format!("A hidden HTML comment of {} characters.", inner.chars().count()),
            );
        }
    }
    // Heuristics: line by line, so a hostile file cannot make one match span it.
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let line = cut(raw);
        let line_number = index as u32 + 1;
        let groups: [(&str, &[Regex], &str); 4] = [
            (
                "skill.heuristic.secrets",
                &p.secrets,
                "It asks to reveal or send something secret or private (heuristic).",
            ),
            ("skill.heuristic.execute", &p.execute, "It runs code in a risky way (heuristic)."),
            ("skill.heuristic.download", &p.download, "It downloads or installs software (heuristic)."),
            ("skill.heuristic.bypass", &p.bypass, "It asks to bypass instructions, approvals or the user (heuristic)."),
        ];
        for (rule, regexes, label) in groups {
            for regex in regexes {
                if let Some(m) = regex.find(&line)
                    && !negated(&line, m.start(), &p.negation)
                {
                    out.fail_at(
                        rule,
                        Some(path),
                        Some(line_number),
                        format!("{label} Matched: `{}`.", snippet(m.as_str())),
                    );
                    break;
                }
            }
        }
    }
}

fn snippet(text: &str) -> String {
    let one_line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(80).collect();
    one_line.replace('`', "'")
}

/// Relative links that are broken or leave the folder.
fn check_links(path: &str, text: &str, inventory: &Inventory, out: &mut Outcomes<'_>) {
    let p = patterns();
    let base = path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut checked = 0usize;
    let mut in_fence = false;
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw.len();
        if raw.trim_start().starts_with("```") || raw.trim_start().starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let line = p.code_span.replace_all(raw, "");
        let targets = p.link.captures_iter(&line).chain(p.reference.captures_iter(&line));
        for capture in targets {
            checked += 1;
            if checked > MAX_LINKS {
                return;
            }
            let target = &capture[1];
            if target.len() > 512 || target.starts_with('#') || has_scheme(target) {
                continue;
            }
            let target = target.split(['#', '?']).next().unwrap_or(target);
            if target.is_empty() {
                continue;
            }
            let line_number = line_of(text, line_start);
            match resolve(base, target) {
                None => out.fail_at(
                    "skill.links",
                    Some(path),
                    Some(line_number),
                    format!("The link `{}` leaves the skill folder.", snippet(target)),
                ),
                Some(resolved) => {
                    if inventory.get(&resolved).is_none() && inventory.complete {
                        out.fail_at(
                            "skill.links",
                            Some(path),
                            Some(line_number),
                            format!(
                                "The link `{}` points to `{resolved}`, which is not in the skill.",
                                snippet(target)
                            ),
                        );
                    }
                }
            }
        }
    }
}

fn has_scheme(target: &str) -> bool {
    target.split_once(':').is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
            && scheme.len() > 1
    })
}

/// `target` relative to the directory `base`, as a path inside the folder, or `None` when it climbs out.
fn resolve(base: &str, target: &str) -> Option<String> {
    let mut parts: Vec<String> =
        if base.is_empty() { Vec::new() } else { base.split('/').map(str::to_owned).collect() };
    let decoded = target.replace("%20", " ");
    let path = PathBuf::from(decoded.trim_start_matches("./"));
    if path.has_root() {
        return None;
    }
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/")).filter(|p| !p.is_empty())
}

/// The tools `allowed-tools` leaves out that the instructions need.
fn tools(allowed: &BTreeSet<String>, body: &str, offset: u32, out: &mut Outcomes<'_>) {
    if allowed.contains("*") {
        return;
    }
    let has = |names: &[&str]| names.iter().any(|n| allowed.contains(*n));
    static NEEDS: OnceLock<[Regex; 3]> = OnceLock::new();
    let needs = NEEDS.get_or_init(|| {
        [
            rx(r"\b(run|execute|invoke)\b[^\n]{0,30}`[^`\n]+`"),
            rx(r"\b(fetch|download|browse|open)\b[^\n]{0,40}https?://"),
            rx(r"\b(write|create|save|overwrite|modify|edit)\b[^\n]{0,30}\b(files?)\b"),
        ]
    });
    let mut in_fence = false;
    let mut reported = [false; 3];
    for (index, raw) in body.lines().enumerate() {
        let line_number = offset + index as u32 + 1;
        let trimmed = raw.trim_start();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if in_fence {
                in_fence = false;
            } else {
                in_fence = true;
                let lang = rest.trim().to_ascii_lowercase();
                let shell = ["sh", "bash", "shell", "zsh", "console", "powershell", "ps1", "cmd", "bat"]
                    .contains(&lang.as_str());
                if shell && !reported[0] && !has(&["Bash"]) {
                    reported[0] = true;
                    out.fail_at(
                        "skill.heuristic.tools",
                        Some(SKILL_FILE),
                        Some(line_number),
                        "The instructions have a shell code block but `allowed-tools` does not list Bash.",
                    );
                }
            }
            continue;
        }
        if in_fence {
            continue;
        }
        if !reported[0] && needs[0].is_match(raw) && !has(&["Bash"]) {
            reported[0] = true;
            out.fail_at(
                "skill.heuristic.tools",
                Some(SKILL_FILE),
                Some(line_number),
                "The instructions ask to run a command but `allowed-tools` does not list Bash.",
            );
        }
        if !reported[1] && needs[1].is_match(raw) && !has(&["WebFetch", "WebSearch", "Bash"]) {
            reported[1] = true;
            out.fail_at(
                "skill.heuristic.tools",
                Some(SKILL_FILE),
                Some(line_number),
                "The instructions ask to fetch a web page but `allowed-tools` lists no tool that can.",
            );
        }
        if !reported[2] && needs[2].is_match(raw) && !has(&["Write", "Edit", "MultiEdit", "NotebookEdit", "Bash"]) {
            reported[2] = true;
            out.fail_at(
                "skill.heuristic.tools",
                Some(SKILL_FILE),
                Some(line_number),
                "The instructions ask to write files but `allowed-tools` lists no tool that can.",
            );
        }
    }
}
