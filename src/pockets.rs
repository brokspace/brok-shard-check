//! Pocket Contexts (brok ADR 0045): the checks of a shard's `contexts`, re-implemented from the specification and
//! pinned by the shared test vectors of brok's `brok-pocket` crate (copied under `vectors/pockets`).
//!
//! This module does not depend on `brok-pocket`: like the tree hash, the format is checked by a second implementation,
//! and both must give the same problem codes for every vector and the same `pocket.json` bytes for every valid pocket
//! (`tests/pocket_vectors.rs`). A problem code never changes meaning; the messages may.
//!
//! [`check_dir`] reads a pocket folder, a contexts folder or a shard exactly as `brok pocket check` does.
//! [`check_shard`] runs it on a package and turns the problems into findings of the `pocket.*` rules, plus
//! `pocket.digest`: every pocket ships a `pocket.json` byte-equal to what its sources compile to.
//!
//! Nothing is run and nothing is written. Sources are read as UTF-8 with `\r\n` turned into `\n` before anything else
//! (sizes, digest, parsing), so the result does not depend on the platform.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest, Sha256};

use crate::outcomes::Outcomes;

/// Version of the `pocket.json` format this module compiles.
pub const SCHEMA: u32 = 1;
/// The compiler name written into every model (`brok-pocket/1`): the compiled output is the same as brok's.
pub const COMPILER: &str = "brok-pocket/1";
/// The file that makes a folder a pocket.
pub const POCKET_FILE: &str = "POCKET.md";
/// The compiled model, next to `POCKET.md`. It is not a source.
pub const MODEL_FILE: &str = "pocket.json";
/// The folder of the items, inside a pocket.
pub const ITEMS_DIR: &str = "items";
/// Kinds an item can have.
pub const KINDS: [&str; 3] = ["note", "decision", "fact"];

/// The limits that keep a pocket curated (ADR 0045, section 3). Sizes are in bytes of the normalized source.
pub mod limits {
    /// Largest `POCKET.md`.
    pub const POCKET_MD_BYTES: usize = 4 * 1024;
    /// Largest item file.
    pub const ITEM_BYTES: usize = 8 * 1024;
    /// Longest item body, in characters.
    pub const BODY_CHARS: usize = 1500;
    /// Most items in a pocket.
    pub const ITEMS: usize = 50;
    /// Largest total of the sources of a pocket.
    pub const SOURCE_BYTES: usize = 64 * 1024;
    /// `budget_tokens` when `POCKET.md` does not set it.
    pub const BUDGET_DEFAULT: u32 = 1200;
    /// Largest `budget_tokens`.
    pub const BUDGET_MAX: u32 = 4000;
    /// Most pockets in a shard.
    pub const POCKETS_PER_SHARD: usize = 10;
}

/// Stable problem codes, the same as `brok-pocket`'s.
pub mod codes {
    /// The folder holds no pocket, or a shard declares no contexts folder.
    pub const NO_POCKETS: &str = "no_pockets";
    /// More than [`crate::pockets::limits::POCKETS_PER_SHARD`] pockets.
    pub const TOO_MANY_POCKETS: &str = "too_many_pockets";
    /// A folder of a contexts folder with no `POCKET.md`.
    pub const MISSING_POCKET_MD: &str = "missing_pocket_md";
    /// A pocket folder name that is not lowercase kebab-case.
    pub const INVALID_NAME: &str = "invalid_name";
    /// `name` in `POCKET.md` is not the folder name.
    pub const NAME_MISMATCH: &str = "name_mismatch";
    /// Front matter that is missing or not a YAML mapping.
    pub const FRONT_MATTER: &str = "front_matter";
    /// A required key is missing or empty.
    pub const MISSING_FIELD: &str = "missing_field";
    /// A key has a value of the wrong type.
    pub const INVALID_FIELD: &str = "invalid_field";
    /// A key the format does not know.
    pub const UNKNOWN_KEY: &str = "unknown_key";
    /// A `brok_` key.
    pub const BROK_KEY: &str = "brok_key";
    /// `budget_tokens` that is 0 or over the maximum.
    pub const INVALID_BUDGET: &str = "invalid_budget";
    /// The items' estimated tokens exceed `budget_tokens`.
    pub const OVER_BUDGET: &str = "over_budget";
    /// `POCKET.md` over its limit.
    pub const POCKET_MD_TOO_LARGE: &str = "pocket_md_too_large";
    /// An item file over its limit.
    pub const ITEM_TOO_LARGE: &str = "item_too_large";
    /// An item body over its limit.
    pub const BODY_TOO_LONG: &str = "body_too_long";
    /// No item in the pocket.
    pub const NO_ITEMS: &str = "no_items";
    /// Too many items.
    pub const TOO_MANY_ITEMS: &str = "too_many_items";
    /// Sources over the total limit.
    pub const POCKET_TOO_LARGE: &str = "pocket_too_large";
    /// `kind` is not a known kind.
    pub const INVALID_KIND: &str = "invalid_kind";
    /// An item file name that is not a kebab-case id.
    pub const INVALID_ID: &str = "invalid_id";
    /// Two item files with the same id.
    pub const DUPLICATE_ID: &str = "duplicate_id";
    /// `relates_to.items` names an item the pocket does not have.
    pub const UNKNOWN_ITEM: &str = "unknown_item";
    /// A glob that does not parse.
    pub const INVALID_GLOB: &str = "invalid_glob";
    /// A link to a file outside the pocket.
    pub const EXTERNAL_LINK: &str = "external_link";
    /// Something that looks like a secret.
    pub const SECRET: &str = "secret";
    /// A source that is not UTF-8.
    pub const NOT_UTF8: &str = "not_utf8";
    /// A file or folder the format has no place for, or a link.
    pub const UNEXPECTED_FILE: &str = "unexpected_file";
    /// A file that could not be read.
    pub const IO: &str = "io";
}

/// One problem found in the sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// Stable code, one of [`codes`].
    pub code: &'static str,
    /// Path of the file, relative to the folder that was checked, with `/` separators.
    pub path: String,
    /// The line in `path`, counted from 1, when the problem is on a line.
    pub line: Option<u32>,
    /// What is wrong and what to do.
    pub message: String,
}

impl Problem {
    fn new(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code, path: path.into(), line: None, message: message.into() }
    }

    fn at(mut self, line: Option<u32>) -> Self {
        self.line = line;
        self
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The model, `pocket.json` schema 1. Fields in alphabetical order so the JSON keys come out sorted.

/// A compiled pocket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pocket {
    /// When the pocket applies to a workspace.
    pub applies_to: AppliesTo,
    /// Most tokens the pocket's items may take in a Context Pack.
    pub budget_tokens: u32,
    /// [`COMPILER`].
    pub compiler: String,
    /// One line about the pocket.
    pub description: String,
    /// Items, sorted by id.
    pub items: Vec<Item>,
    /// Item-to-item links, sorted.
    pub links: Vec<Link>,
    /// The pocket name (its folder).
    pub name: String,
    /// [`SCHEMA`].
    pub schema: u32,
    /// `tree-v1` digest of the normalized sources.
    pub source_digest: String,
    /// Counts.
    pub stats: Stats,
    /// The body of `POCKET.md`.
    pub summary: String,
    /// Topics, as written.
    pub topics: Vec<String>,
}

/// `applies_to` of `POCKET.md`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliesTo {
    /// Globs of files that must exist in the workspace.
    pub files: Vec<String>,
    /// Languages.
    pub languages: Vec<String>,
    /// Globs of workspace paths.
    pub paths: Vec<String>,
}

/// One item of a pocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// The text, trimmed.
    pub body: String,
    /// The file stem.
    pub id: String,
    /// `note`, `decision` or `fact`.
    pub kind: String,
    /// What the item is about.
    pub relates_to: RelatesTo,
    /// Tags, as written.
    pub tags: Vec<String>,
    /// BM25 terms of title, tags and body, with their counts.
    pub terms: BTreeMap<String, u32>,
    /// The title.
    pub title: String,
    /// Estimated tokens of the title and body.
    pub tokens: u32,
}

/// `relates_to` of an item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatesTo {
    /// Ids of other items of the same pocket.
    pub items: Vec<String>,
    /// Globs over workspace paths.
    pub paths: Vec<String>,
    /// Symbol names.
    pub symbols: Vec<String>,
}

/// A link from one item to another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Link {
    /// The item that names the other.
    pub from: String,
    /// The item named.
    pub to: String,
}

/// Counts of a pocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Number of items.
    pub items: u32,
    /// Bytes of the normalized sources.
    pub source_bytes: u32,
    /// Estimated tokens of all items.
    pub tokens: u32,
}

impl Pocket {
    /// The bytes of `pocket.json`: pretty JSON with a final newline.
    pub fn to_json(&self) -> String {
        let mut json = serde_json::to_string_pretty(self).expect("a pocket always serializes: plain data");
        json.push('\n');
        json
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Compiling one pocket.

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9-]{1,63}$").expect("valid name pattern"));
static ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,63}$").expect("valid id pattern"));
static INLINE_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\]\(\s*<?([^)\s>]+)").expect("valid inline link pattern"));
static REFERENCE_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s|$)").expect("valid reference pattern"));

/// The source being read, for line numbers.
struct Src<'a> {
    path: &'a str,
    text: &'a str,
}

impl Src<'_> {
    /// The line of the first `key:` (in YAML, plain or quoted).
    fn key_line(&self, key: &str) -> Option<u32> {
        self.text
            .lines()
            .position(|line| {
                let line = line.trim_start().trim_start_matches("- ");
                [key.to_owned(), format!("\"{key}\""), format!("'{key}'")]
                    .iter()
                    .any(|k| line.strip_prefix(k.as_str()).is_some_and(|rest| rest.trim_start().starts_with(':')))
            })
            .map(|i| i as u32 + 1)
    }
}

/// The line, counted from 1, of a byte offset of `text`.
fn line_of(text: &str, offset: usize) -> u32 {
    text[..offset.min(text.len())].matches('\n').count() as u32 + 1
}

/// Checks the sources of the pocket `name` and compiles them. `files` maps paths relative to the pocket folder
/// (`POCKET.md`, `items/<id>.md`, `items/<id>.yml`) to their bytes. Returns the model when there is no problem, and
/// every problem found otherwise.
pub fn compile(name: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<Pocket, Vec<Problem>> {
    let mut problems = Vec::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();
    for (path, bytes) in files {
        match std::str::from_utf8(bytes) {
            Ok(text) => {
                sources.insert(path.clone(), text.replace("\r\n", "\n"));
            }
            Err(_) => problems.push(Problem::new(codes::NOT_UTF8, path, "not UTF-8: save the file as UTF-8")),
        }
    }

    if !NAME.is_match(name) {
        problems.push(Problem::new(
            codes::INVALID_NAME,
            "",
            format!("pocket folder `{name}` must be lowercase kebab-case (a-z, 0-9, -), 2 to 64 characters"),
        ));
    }

    let header = match sources.get(POCKET_FILE) {
        Some(text) => header(name, &Src { path: POCKET_FILE, text }, &mut problems),
        None if files.contains_key(POCKET_FILE) => None,
        None => {
            problems.push(Problem::new(codes::MISSING_POCKET_MD, POCKET_FILE, "no POCKET.md: create one"));
            None
        }
    };

    let mut items = Vec::new();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let item_files: Vec<&String> = files.keys().filter(|p| p.starts_with(&format!("{ITEMS_DIR}/"))).collect();
    for path in &item_files {
        let Some(text) = sources.get(*path) else { continue };
        let file = &path[ITEMS_DIR.len() + 1..];
        let (id, yml) = match file.rsplit_once('.') {
            Some((stem, "md")) => (stem, false),
            Some((stem, "yml")) => (stem, true),
            _ => {
                problems.push(Problem::new(
                    codes::UNEXPECTED_FILE,
                    path.as_str(),
                    "items are `<id>.md` or `<id>.yml` files: rename or remove this one",
                ));
                continue;
            }
        };
        if !ID.is_match(id) {
            problems.push(Problem::new(
                codes::INVALID_ID,
                path.as_str(),
                format!("item id `{id}` (the file name) must be lowercase kebab-case, at most 64 characters"),
            ));
        }
        if let Some(other) = seen.insert(id.to_owned(), (*path).clone()) {
            problems.push(Problem::new(
                codes::DUPLICATE_ID,
                path.as_str(),
                format!("`{other}` has the same id `{id}`: keep one of them"),
            ));
            continue;
        }
        if text.len() > limits::ITEM_BYTES {
            problems.push(Problem::new(
                codes::ITEM_TOO_LARGE,
                path.as_str(),
                format!("{} bytes, over {}: split the item", text.len(), limits::ITEM_BYTES),
            ));
        }
        if let Some(item) = item(id, &Src { path, text }, yml, &mut problems) {
            items.push(item);
        }
    }
    if item_files.is_empty() {
        problems.push(Problem::new(codes::NO_ITEMS, ITEMS_DIR, "no items: add at least one `items/<id>.md`"));
    } else if item_files.len() > limits::ITEMS {
        problems.push(Problem::new(
            codes::TOO_MANY_ITEMS,
            ITEMS_DIR,
            format!("{} items, over {}: split the pocket by topic", item_files.len(), limits::ITEMS),
        ));
    }

    let ids: BTreeSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
    let mut links = BTreeSet::new();
    for item in &items {
        let path = &seen[&item.id];
        for to in &item.relates_to.items {
            if to == &item.id || !ids.contains(to.as_str()) {
                let line = sources.get(path).and_then(|text| Src { path, text }.key_line(to));
                problems.push(
                    Problem::new(
                        codes::UNKNOWN_ITEM,
                        path.as_str(),
                        format!("relates_to.items names `{to}`, which is not another item of this pocket"),
                    )
                    .at(line),
                );
            } else {
                links.insert(Link { from: item.id.clone(), to: to.clone() });
            }
        }
    }

    for (path, text) in &sources {
        external_links(path, text, &mut problems);
        let (count, first) = find_secrets(text);
        if count > 0 {
            problems.push(
                Problem::new(
                    codes::SECRET,
                    path.as_str(),
                    format!(
                        "{count} value(s) that look like a secret: remove them (a pocket is shared and ends up in prompts)"
                    ),
                )
                .at(first.map(|offset| line_of(text, offset))),
            );
        }
    }

    let source_bytes: usize = sources.values().map(String::len).sum();
    if source_bytes > limits::SOURCE_BYTES {
        problems.push(Problem::new(
            codes::POCKET_TOO_LARGE,
            "",
            format!("sources are {source_bytes} bytes, over {}: split the pocket by topic", limits::SOURCE_BYTES),
        ));
    }
    let tokens: u32 = items.iter().map(|i| i.tokens).sum();
    if let Some(header) = &header
        && tokens > header.budget_tokens
    {
        problems.push(Problem::new(
            codes::OVER_BUDGET,
            ITEMS_DIR,
            format!(
                "items are about {tokens} tokens, over budget_tokens {}: shorten or remove items",
                header.budget_tokens
            ),
        ));
    }

    let Some(header) = header else { return Err(problems) };
    if !problems.is_empty() {
        return Err(problems);
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    let normalized: BTreeMap<String, Vec<u8>> = sources.into_iter().map(|(p, t)| (p, t.into_bytes())).collect();
    Ok(Pocket {
        applies_to: header.applies_to,
        budget_tokens: header.budget_tokens,
        compiler: COMPILER.to_owned(),
        description: header.description,
        links: links.into_iter().collect(),
        name: name.to_owned(),
        schema: SCHEMA,
        source_digest: tree_v1(&normalized),
        stats: Stats { items: items.len() as u32, source_bytes: source_bytes as u32, tokens },
        items,
        summary: header.summary,
        topics: header.topics,
    })
}

struct Header {
    description: String,
    topics: Vec<String>,
    applies_to: AppliesTo,
    budget_tokens: u32,
    summary: String,
}

fn header(name: &str, src: &Src<'_>, problems: &mut Vec<Problem>) -> Option<Header> {
    let path = src.path;
    if src.text.len() > limits::POCKET_MD_BYTES {
        problems.push(Problem::new(
            codes::POCKET_MD_TOO_LARGE,
            path,
            format!("{} bytes, over {}: keep the summary short", src.text.len(), limits::POCKET_MD_BYTES),
        ));
    }
    let (map, body) = front_matter(src, problems)?;
    nested_keys(src, "", &map, &["name", "description", "topics", "applies_to", "budget_tokens"], problems);
    match string(src, &map, "name", problems) {
        Some(n) if n == name => {}
        Some(n) => problems.push(
            Problem::new(codes::NAME_MISMATCH, path, format!("name `{n}` must be the folder name `{name}`"))
                .at(src.key_line("name")),
        ),
        None => {}
    }
    let description = string(src, &map, "description", problems);
    let topics = list(src, &map, "topics", problems);
    let no_topics = map.get("topics").is_none_or(|v| v.is_null() || v.as_sequence().is_some_and(|s| s.is_empty()));
    if no_topics {
        problems.push(
            Problem::new(codes::MISSING_FIELD, path, "no `topics`: list what the pocket is about")
                .at(src.key_line("topics")),
        );
    }
    let mut applies_to = AppliesTo::default();
    if let Some(value) = map.get("applies_to") {
        match value.as_mapping() {
            Some(inner) => {
                nested_keys(src, "applies_to", inner, &["languages", "files", "paths"], problems);
                applies_to.languages = list(src, inner, "languages", problems);
                applies_to.files = globs(src, inner, "files", problems);
                applies_to.paths = globs(src, inner, "paths", problems);
            }
            None if value.is_null() => {}
            None => problems.push(
                Problem::new(
                    codes::INVALID_FIELD,
                    path,
                    "`applies_to` must be a mapping with `languages`, `files` and `paths`",
                )
                .at(src.key_line("applies_to")),
            ),
        }
    }
    let budget_tokens = match map.get("budget_tokens") {
        None | Some(Value::Null) => limits::BUDGET_DEFAULT,
        Some(value) => match value.as_u64() {
            Some(n) if n >= 1 && n <= u64::from(limits::BUDGET_MAX) => n as u32,
            _ => {
                problems.push(
                    Problem::new(
                        codes::INVALID_BUDGET,
                        path,
                        format!("`budget_tokens` must be a whole number from 1 to {}", limits::BUDGET_MAX),
                    )
                    .at(src.key_line("budget_tokens")),
                );
                limits::BUDGET_DEFAULT
            }
        },
    };
    Some(Header {
        description: description.unwrap_or_default(),
        topics,
        applies_to,
        budget_tokens,
        summary: body.trim().to_owned(),
    })
}

fn item(id: &str, src: &Src<'_>, yml: bool, problems: &mut Vec<Problem>) -> Option<Item> {
    let path = src.path;
    let (map, body) = if yml {
        match serde_yaml_ng::from_str::<Value>(src.text) {
            Ok(Value::Mapping(map)) => {
                let body = match map.get("body") {
                    Some(Value::String(s)) => s.clone(),
                    Some(_) => {
                        problems.push(
                            Problem::new(codes::INVALID_FIELD, path, "`body` must be text").at(src.key_line("body")),
                        );
                        String::new()
                    }
                    None => String::new(),
                };
                (map, body)
            }
            _ => {
                problems.push(Problem::new(
                    codes::FRONT_MATTER,
                    path,
                    "not a YAML mapping: write `title`, `kind`, `tags`, `relates_to` and `body` keys",
                ));
                return None;
            }
        }
    } else {
        front_matter(src, problems)?
    };
    let allowed: &[&str] =
        if yml { &["title", "kind", "tags", "relates_to", "body"] } else { &["title", "kind", "tags", "relates_to"] };
    nested_keys(src, "", &map, allowed, problems);
    let title = string(src, &map, "title", problems);
    let kind = match map.get("kind") {
        Some(Value::String(k)) if KINDS.contains(&k.as_str()) => Some(k.clone()),
        None => {
            problems.push(Problem::new(codes::MISSING_FIELD, path, "no `kind`: use note, decision or fact"));
            None
        }
        Some(_) => {
            problems.push(
                Problem::new(
                    codes::INVALID_KIND,
                    path,
                    "`kind` must be note, decision or fact (constraint, convention, discovery and risk are tags)",
                )
                .at(src.key_line("kind")),
            );
            None
        }
    };
    let tags = list(src, &map, "tags", problems);
    let mut relates_to = RelatesTo::default();
    if let Some(value) = map.get("relates_to") {
        match value.as_mapping() {
            Some(inner) => {
                nested_keys(src, "relates_to", inner, &["paths", "symbols", "items"], problems);
                relates_to.paths = globs(src, inner, "paths", problems);
                relates_to.symbols = list(src, inner, "symbols", problems);
                relates_to.items = list(src, inner, "items", problems);
            }
            None if value.is_null() => {}
            None => problems.push(
                Problem::new(
                    codes::INVALID_FIELD,
                    path,
                    "`relates_to` must be a mapping with `paths`, `symbols` and `items`",
                )
                .at(src.key_line("relates_to")),
            ),
        }
    }
    let body = body.trim().to_owned();
    if body.is_empty() {
        problems.push(Problem::new(codes::MISSING_FIELD, path, "the item has no body: write the note"));
    }
    let chars = body.chars().count();
    if chars > limits::BODY_CHARS {
        problems.push(Problem::new(
            codes::BODY_TOO_LONG,
            path,
            format!("body is {chars} characters, over {}: shorten it or split the item", limits::BODY_CHARS),
        ));
    }
    let (title, kind) = (title?, kind?);
    let mut terms = BTreeMap::new();
    let indexed = format!("{title}\n{}\n{body}", tags.join(" "));
    for term in tokenize(&indexed) {
        *terms.entry(term).or_insert(0u32) += 1;
    }
    let tokens = estimate_tokens(&format!("{title}\n\n{body}")) as u32;
    Some(Item { body, id: id.to_owned(), kind, relates_to, tags, terms, title, tokens })
}

/// Splits `---` front matter from the body.
fn front_matter(src: &Src<'_>, problems: &mut Vec<Problem>) -> Option<(Mapping, String)> {
    let path = src.path;
    let text = src.text.strip_prefix('\u{feff}').unwrap_or(src.text);
    let parsed = text.strip_prefix("---\n").and_then(|rest| {
        if let Some(yaml) = rest.strip_prefix("---\n") {
            return Some(("", yaml));
        }
        let end = rest
            .find("\n---\n")
            .map(|i| (i, i + 5))
            .or_else(|| rest.ends_with("\n---").then(|| (rest.len() - 4, rest.len())))?;
        Some((&rest[..end.0], &rest[end.1..]))
    });
    let Some((yaml, body)) = parsed else {
        problems.push(
            Problem::new(codes::FRONT_MATTER, path, "no front matter: start the file with `---`, the keys, then `---`")
                .at(Some(1)),
        );
        return None;
    };
    match serde_yaml_ng::from_str::<Value>(yaml) {
        Ok(Value::Mapping(map)) => Some((map, body.to_owned())),
        Ok(Value::Null) => Some((Mapping::new(), body.to_owned())),
        Ok(_) => {
            problems
                .push(Problem::new(codes::FRONT_MATTER, path, "front matter must be YAML keys and values").at(Some(1)));
            None
        }
        Err(e) => {
            // The YAML starts on line 2 of the file.
            let line = e.location().map(|l| l.line() as u32 + 1).or(Some(1));
            problems
                .push(Problem::new(codes::FRONT_MATTER, path, format!("front matter is not valid YAML: {e}")).at(line));
            None
        }
    }
}

fn nested_keys(src: &Src<'_>, parent: &str, map: &Mapping, allowed: &[&str], problems: &mut Vec<Problem>) {
    let path = src.path;
    let prefix = if parent.is_empty() { String::new() } else { format!("{parent}.") };
    for key in map.keys() {
        let Some(key) = key.as_str() else {
            problems.push(Problem::new(codes::INVALID_FIELD, path, "keys must be text"));
            continue;
        };
        if key.starts_with("brok_") {
            problems.push(
                Problem::new(
                    codes::BROK_KEY,
                    path,
                    format!("`{prefix}{key}`: brok works out `brok_` keys itself, remove it"),
                )
                .at(src.key_line(key)),
            );
        } else if !allowed.contains(&key) {
            problems.push(
                Problem::new(
                    codes::UNKNOWN_KEY,
                    path,
                    format!("unknown key `{prefix}{key}`: the keys are {}", allowed.join(", ")),
                )
                .at(src.key_line(key)),
            );
        }
    }
}

fn string(src: &Src<'_>, map: &Mapping, key: &str, problems: &mut Vec<Problem>) -> Option<String> {
    match map.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        None | Some(Value::Null) | Some(Value::String(_)) => {
            problems.push(
                Problem::new(codes::MISSING_FIELD, src.path, format!("no `{key}`: add it")).at(src.key_line(key)),
            );
            None
        }
        Some(_) => {
            problems.push(
                Problem::new(codes::INVALID_FIELD, src.path, format!("`{key}` must be text")).at(src.key_line(key)),
            );
            None
        }
    }
}

fn list(src: &Src<'_>, map: &Mapping, key: &str, problems: &mut Vec<Problem>) -> Vec<String> {
    match map.get(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(values)) => {
            let mut out = Vec::new();
            for value in values {
                match value {
                    Value::String(s) if !s.trim().is_empty() => out.push(s.trim().to_owned()),
                    _ => {
                        problems.push(
                            Problem::new(
                                codes::INVALID_FIELD,
                                src.path,
                                format!("`{key}` must be a list of text values"),
                            )
                            .at(src.key_line(key)),
                        );
                        return Vec::new();
                    }
                }
            }
            out
        }
        Some(_) => {
            problems.push(
                Problem::new(codes::INVALID_FIELD, src.path, format!("`{key}` must be a list (`[a, b]`)"))
                    .at(src.key_line(key)),
            );
            Vec::new()
        }
    }
}

fn globs(src: &Src<'_>, map: &Mapping, key: &str, problems: &mut Vec<Problem>) -> Vec<String> {
    let values = list(src, map, key, problems);
    for glob in &values {
        if let Err(e) = globset::Glob::new(glob) {
            problems.push(
                Problem::new(codes::INVALID_GLOB, src.path, format!("`{key}`: `{glob}` is not a glob: {e}"))
                    .at(src.key_line(key)),
            );
        }
    }
    values
}

/// Refuses links that point to a file outside the pocket: absolute paths, `file:` URLs and relative paths that climb
/// out of it. Web links (`https:`, `mailto:`) and anchors are fine.
fn external_links(path: &str, text: &str, problems: &mut Vec<Problem>) {
    let targets = INLINE_LINK
        .captures_iter(text)
        .chain(REFERENCE_LINK.captures_iter(text))
        .filter_map(|c| c.get(1).map(|m| (m.start(), m.as_str())));
    let base = path.matches('/').count() as i64;
    for (offset, target) in targets {
        let lower = target.to_ascii_lowercase();
        let leaves = if let Some((scheme, _)) = lower.split_once(':')
            && scheme.len() > 1
            && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        {
            !matches!(scheme, "http" | "https" | "mailto")
        } else if target.starts_with('#') {
            false
        } else if target.starts_with('/') || target.starts_with('\\') || target.get(1..2) == Some(":") {
            true
        } else {
            let clean = target.split(['#', '?']).next().unwrap_or_default();
            let mut depth = base;
            let mut out = false;
            for part in clean.split(['/', '\\']) {
                match part {
                    ".." => depth -= 1,
                    "" | "." => {}
                    _ => depth += 1,
                }
                if depth < 0 {
                    out = true;
                    break;
                }
            }
            out
        };
        if leaves {
            problems.push(
                Problem::new(
                    codes::EXTERNAL_LINK,
                    path,
                    format!("link `{target}` leaves the pocket: link to a web page or to a file of this pocket"),
                )
                .at(Some(line_of(text, offset))),
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Secrets: the patterns brok masks in memories (`brok-core` `memory::find_secrets`).

static SECRETS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // Private keys.
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        // Provider tokens.
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b",
        r"\bgithub_pat_[A-Za-z0-9_]{40,}\b",
        r"\bglpat-[A-Za-z0-9_-]{20,}\b",
        r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
        r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b",
        r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        // JSON web tokens.
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        // Credentials in URLs.
        r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]+@",
    ]
    .iter()
    .map(|pattern| Regex::new(pattern).expect("valid secret pattern"))
    .collect()
});

static ASSIGNED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[a-z0-9_.-]*)(\s*[:=]\s*)(["']?)([^\s"',;]{6,})"#,
    )
    .expect("valid assignment pattern")
});

/// How many secret-looking values `text` holds (counted as brok counts them) and the byte offset of the first one.
fn find_secrets(text: &str) -> (usize, Option<usize>) {
    let mut count = 0;
    let mut first: Option<usize> = None;
    let mut note = |offset: usize| first = Some(first.map_or(offset, |f| f.min(offset)));
    let mut rest = text.to_owned();
    for pattern in SECRETS.iter() {
        if let Some(found) = pattern.find(text) {
            note(found.start());
        }
        if pattern.is_match(&rest) {
            count += 1;
            rest = pattern.replace_all(&rest, "[secret]").into_owned();
        }
    }
    for captures in ASSIGNED_SECRET.captures_iter(&rest) {
        if !captures[4].contains("[secret]") {
            count += 1;
        }
    }
    // Offsets in `rest` drift after a replacement, so the assignment is found again in the original text.
    if count > 0 && first.is_none() {
        first = ASSIGNED_SECRET.find(text).map(|m| m.start());
    }
    (count, first)
}

// ---------------------------------------------------------------------------------------------------------------
// Tokens and terms, as `brok pack` estimates and indexes them.

const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of", "on", "or", "that", "the",
    "this", "to", "was", "with",
];

/// The conservative token estimate: ASCII counts one token per three characters, rounded up, every other character
/// one token.
pub fn estimate_tokens(text: &str) -> usize {
    let (mut ascii, mut other) = (0usize, 0usize);
    for c in text.chars() {
        if c.is_ascii() {
            ascii += 1;
        } else {
            other += 1;
        }
    }
    ascii.div_ceil(3) + other
}

/// The BM25 terms of a text: lowercase words and the parts of identifiers, without stop words or one-letter words.
pub fn tokenize(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .flat_map(|word| {
            let parts = split_identifier(word);
            let whole = (parts.len() > 1).then(|| word.trim_matches('_').to_lowercase());
            whole.into_iter().chain(parts)
        })
        .filter(|token| token.len() > 1 && !STOPWORDS.contains(&token.as_str()))
}

fn split_identifier(word: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for segment in word.split('_').filter(|s| !s.is_empty()) {
        let chars: Vec<char> = segment.chars().collect();
        let mut start = 0;
        for i in 1..chars.len() {
            let (prev, cur) = (chars[i - 1], chars[i]);
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_lowercase());
            let boundary = (prev.is_lowercase() && cur.is_uppercase())
                || (prev.is_uppercase() && cur.is_uppercase() && next_is_lower);
            if boundary {
                parts.push(chars[start..i].iter().collect::<String>().to_lowercase());
                start = i;
            }
        }
        parts.push(chars[start..].iter().collect::<String>().to_lowercase());
    }
    parts
}

/// `tree-v1:sha256:<hex>` of files held in memory (`docs/tree-hash.md`); the paths are already checked.
fn tree_v1(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"brok-tree-v1\0");
    hasher.update((files.len() as u64).to_be_bytes());
    for (path, content) in files {
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update((content.len() as u64).to_be_bytes());
        hasher.update(Sha256::digest(content));
    }
    format!("tree-v1:sha256:{}", hex::encode(hasher.finalize()))
}

// ---------------------------------------------------------------------------------------------------------------
// Reading from disk.

/// What checking a folder found.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// The pockets, in path order.
    pub pockets: Vec<PocketReport>,
    /// Problems that belong to no single pocket.
    pub problems: Vec<Problem>,
}

/// One pocket of a [`Report`].
#[derive(Debug, Clone)]
pub struct PocketReport {
    /// The pocket name (its folder).
    pub name: String,
    /// Its folder, relative to the folder checked (`""` when a pocket folder itself was checked).
    pub path: String,
    /// The compiled model when the pocket has no problem.
    pub model: Option<Pocket>,
    /// The `pocket.json` shipped next to the sources, as read (`None` when there is none).
    pub shipped: Option<Vec<u8>>,
    /// Its problems, paths relative to the folder checked.
    pub problems: Vec<Problem>,
}

impl Report {
    /// Whether nothing is wrong.
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty() && self.pockets.iter().all(|p| p.problems.is_empty())
    }

    /// Every problem, folder-level first.
    pub fn all_problems(&self) -> impl Iterator<Item = &Problem> {
        self.problems.iter().chain(self.pockets.iter().flat_map(|p| p.problems.iter()))
    }
}

/// Reads the sources of the pocket in `dir`: `POCKET.md` and the files of `items/`, paths relative to `dir`, and the
/// shipped `pocket.json` if any. Links, folders inside `items/` and other files are problems.
/// The sources, the shipped `pocket.json` and the problems of reading.
type Read = (BTreeMap<String, Vec<u8>>, Option<Vec<u8>>, Vec<Problem>);

fn read_pocket(dir: &Path) -> Read {
    let mut files = BTreeMap::new();
    let mut problems = Vec::new();
    let mut shipped = None;
    collect(dir, "", &mut files, &mut shipped, &mut problems);
    (files, shipped, problems)
}

fn collect(
    dir: &Path,
    prefix: &str,
    files: &mut BTreeMap<String, Vec<u8>>,
    shipped: &mut Option<Vec<u8>>,
    problems: &mut Vec<Problem>,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            problems.push(Problem::new(codes::IO, prefix.trim_end_matches('/'), format!("cannot read: {e}")));
            return;
        }
    };
    let mut names: Vec<_> = entries.filter_map(Result::ok).collect();
    names.sort_by_key(|e| e.file_name());
    for entry in names {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            problems.push(Problem::new(codes::UNEXPECTED_FILE, prefix, "a file name that is not UTF-8: rename it"));
            continue;
        };
        let rel = format!("{prefix}{name}");
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            problems.push(Problem::new(codes::IO, &rel, "cannot read its metadata"));
            continue;
        };
        if prefix.is_empty() && name == MODEL_FILE {
            if meta.is_file() {
                *shipped = std::fs::read(entry.path()).ok();
            }
            continue;
        }
        let expected = if prefix.is_empty() {
            (name == POCKET_FILE && meta.is_file()) || (name == ITEMS_DIR && meta.is_dir())
        } else {
            meta.is_file()
        };
        if !expected {
            problems.push(Problem::new(
                codes::UNEXPECTED_FILE,
                &rel,
                "a pocket holds POCKET.md, pocket.json and files in items/ only (no links, no subfolders): remove it",
            ));
            continue;
        }
        if meta.is_dir() {
            collect(&entry.path(), &format!("{rel}/"), files, shipped, problems);
        } else {
            match std::fs::read(entry.path()) {
                Ok(bytes) => {
                    files.insert(rel, bytes);
                }
                Err(e) => problems.push(Problem::new(codes::IO, &rel, format!("cannot read: {e}"))),
            }
        }
    }
}

/// Finds the pocket folders below `dir`: `dir` itself when it holds `POCKET.md`, else the folders of each contexts
/// folder `shard.json` declares, else the folders of `dir/contexts`, else the folders of `dir`.
fn locate(dir: &Path, problems: &mut Vec<Problem>) -> Vec<(String, PathBuf)> {
    if dir.join(POCKET_FILE).is_file() {
        return vec![(String::new(), dir.to_path_buf())];
    }
    let mut roots = Vec::new();
    let manifest = dir.join("shard.json");
    if manifest.is_file() {
        let declared = std::fs::read(&manifest)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|json| json.get("contexts").cloned());
        match declared {
            Some(serde_json::Value::Array(values)) => {
                for value in values {
                    match value.as_str().map(|s| s.trim_end_matches('/')) {
                        Some(root)
                            if !root.is_empty()
                                && !root.starts_with('/')
                                && !root.contains('\\')
                                && root.split('/').all(|c| !c.is_empty() && c != "." && c != "..") =>
                        {
                            roots.push(root.to_owned());
                        }
                        _ => problems.push(Problem::new(
                            codes::INVALID_FIELD,
                            "shard.json",
                            "`contexts` lists folders relative to the shard, such as `[\"contexts\"]`",
                        )),
                    }
                }
            }
            _ => {
                problems.push(Problem::new(
                    codes::NO_POCKETS,
                    "shard.json",
                    "shard.json declares no `contexts`: add `\"contexts\": [\"contexts\"]`",
                ));
                return Vec::new();
            }
        }
    } else if dir.join("contexts").is_dir() {
        roots.push("contexts".to_owned());
    } else {
        roots.push(String::new());
    }
    let mut found = Vec::new();
    for root in roots {
        // A contexts folder that is a link is not followed.
        let real = std::fs::symlink_metadata(dir.join(&root)).is_ok_and(|m| m.is_dir());
        let entries = if real { std::fs::read_dir(dir.join(&root)).ok() } else { None };
        let Some(entries) = entries else {
            problems.push(Problem::new(codes::IO, &root, "cannot read this contexts folder"));
            continue;
        };
        let mut folders: Vec<_> = entries
            .filter_map(Result::ok)
            .filter(|e| std::fs::symlink_metadata(e.path()).is_ok_and(|m| m.is_dir()))
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|name| !name.starts_with('.'))
            .collect();
        folders.sort();
        for name in folders {
            let rel = join(&root, &name);
            let path = dir.join(&root).join(&name);
            if path.join(POCKET_FILE).is_file() {
                found.push((rel, path));
            } else if !root.is_empty() {
                problems.push(Problem::new(
                    codes::MISSING_POCKET_MD,
                    &rel,
                    "a folder of a contexts folder without POCKET.md: add one or move the folder",
                ));
            }
        }
    }
    if found.is_empty() {
        problems.push(Problem::new(
            codes::NO_POCKETS,
            "",
            "no pocket here: pass a pocket folder (with POCKET.md), or a shard with contexts (`brok pocket new`)",
        ));
    } else if found.len() > limits::POCKETS_PER_SHARD {
        problems.push(Problem::new(
            codes::TOO_MANY_POCKETS,
            "",
            format!("{} pockets, over {}: move some to another shard", found.len(), limits::POCKETS_PER_SHARD),
        ));
    }
    found
}

/// Checks and compiles every pocket in `dir` (a pocket, a contexts folder or a shard), as `brok pocket check` does.
/// Writes nothing.
pub fn check_dir(dir: &Path) -> Report {
    let mut report = Report::default();
    for (rel, path) in locate(dir, &mut report.problems) {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
        let (files, shipped, mut problems) = read_pocket(&path);
        let model = match compile(&name, &files) {
            Ok(model) => problems.is_empty().then_some(model),
            Err(found) => {
                problems.extend(found);
                None
            }
        };
        for problem in &mut problems {
            problem.path = join(&rel, &problem.path);
        }
        report.pockets.push(PocketReport { name, path: rel, model, shipped, problems });
    }
    report
}

fn join(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_owned(),
        (_, true) => a.to_owned(),
        _ => format!("{a}/{b}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The rules of the baseline ruleset.

/// The rule of the baseline ruleset a problem code belongs to.
pub fn rule_of(code: &str) -> &'static str {
    match code {
        codes::TOO_MANY_POCKETS
        | codes::INVALID_BUDGET
        | codes::OVER_BUDGET
        | codes::POCKET_MD_TOO_LARGE
        | codes::ITEM_TOO_LARGE
        | codes::BODY_TOO_LONG
        | codes::TOO_MANY_ITEMS
        | codes::POCKET_TOO_LARGE => "pocket.limit",
        codes::EXTERNAL_LINK => "pocket.link",
        codes::SECRET => "pocket.secret",
        _ => "pocket.structure",
    }
}

/// The ids of the pocket rules, in ruleset order.
pub const RULES: [&str; 5] = ["pocket.structure", "pocket.limit", "pocket.link", "pocket.secret", "pocket.digest"];

/// What the SBOM and the text report say about a pocket that compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The pocket name.
    pub name: String,
    /// Its folder, relative to the package root.
    pub path: String,
    /// `tree-v1` digest of its sources.
    pub source_digest: String,
    /// Items.
    pub items: u32,
    /// Estimated tokens of all items.
    pub tokens: u32,
    /// `budget_tokens`.
    pub budget_tokens: u32,
}

/// Runs the pocket rules on the package in `root`, whose manifest declares `contexts`. Returns the pockets that
/// compiled. A shard that declares no contexts gets `not_applicable`.
pub fn check_shard(root: &Path, contexts: &[String], out: &mut Outcomes<'_>) -> Vec<Summary> {
    if contexts.is_empty() {
        for id in RULES {
            out.not_applicable(id, "the manifest declares no contexts");
        }
        return Vec::new();
    }
    let report = check_dir(root);
    for problem in report.all_problems() {
        let location = Some(problem.path.as_str()).filter(|p| !p.is_empty());
        let message = format!("[{}] {}.", problem.code, problem.message.trim_end_matches('.'));
        if problem.code == codes::IO {
            out.error(rule_of(problem.code), message);
        } else {
            out.fail_at(rule_of(problem.code), location, problem.line, message);
        }
    }
    let mut summaries = Vec::new();
    for pocket in &report.pockets {
        let target = join(&pocket.path, MODEL_FILE);
        let Some(model) = &pocket.model else {
            out.not_run("pocket.digest", "a pocket has problems, so it does not compile");
            continue;
        };
        let json = model.to_json();
        match &pocket.shipped {
            None => out.fail(
                "pocket.digest",
                Some(&target),
                "There is no pocket.json: run `brok pocket build` and ship the file.",
            ),
            Some(bytes) if bytes.as_slice() != json.as_bytes() => {
                let shipped = serde_json::from_slice::<serde_json::Value>(bytes).ok();
                let digest = shipped.as_ref().and_then(|v| v.get("source_digest")).and_then(|v| v.as_str());
                let why = match digest {
                    Some(d) if d != model.source_digest => "its source_digest is not the digest of the sources",
                    _ => "it is not what the sources compile to",
                };
                out.fail("pocket.digest", Some(&target), format!("pocket.json is stale or edited: {why}."));
            }
            Some(_) => {}
        }
        summaries.push(Summary {
            name: pocket.name.clone(),
            path: pocket.path.clone(),
            source_digest: model.source_digest.clone(),
            items: model.stats.items,
            tokens: model.stats.tokens,
            budget_tokens: model.budget_tokens,
        });
    }
    summaries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_terms_match_brok() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 2);
        assert_eq!(estimate_tokens("é"), 1);
        let tokens: Vec<String> = tokenize("fn parseHTTPConfig(user_id: u32) -> the Result").collect();
        assert_eq!(
            tokens,
            ["fn", "parsehttpconfig", "parse", "http", "config", "user_id", "user", "id", "u32", "result"]
        );
    }

    #[test]
    fn secrets_are_counted_and_located() {
        let text = "intro\napi_key = \"ghp_abcdefghijklmnopqrstuvwxyz0123456789\" password: hunter2hunter";
        let (count, first) = find_secrets(text);
        assert_eq!(count, 2);
        assert_eq!(line_of(text, first.unwrap()), 2);
        assert_eq!(find_secrets("the token expires after 10 minutes").0, 0);
    }

    #[test]
    fn every_code_has_a_rule() {
        for code in [codes::SECRET, codes::EXTERNAL_LINK, codes::OVER_BUDGET, codes::NO_POCKETS] {
            assert!(RULES.contains(&rule_of(code)));
        }
    }
}
