//! The rules of the baseline ruleset. Each function reads the listing and the manifest, never opens a file of the
//! package other than `shard.json`, and never runs anything: `build.command`, the entrypoint and scripts are text here.

use std::collections::BTreeMap;

use brok_sdk::ShardManifest;
use brok_sdk::manifest::MANIFEST_FILE;
use serde_json::Value;

use crate::inventory::{Inventory, ItemKind, Problem};
use crate::outcomes::Outcomes;

/// Largest `shard.json` read.
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// Programs that run a string as code.
const SHELLS: &[&str] =
    &["sh", "bash", "zsh", "fish", "dash", "ash", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh"];
const KNOWN_OS: &[&str] = &["linux", "macos", "windows", "freebsd"];
const KNOWN_ARCH: &[&str] = &["x86_64", "aarch64", "x86", "arm", "riscv64"];

/// What was understood of `shard.json`.
#[derive(Debug, Default)]
pub struct Loaded {
    /// The manifest, when it parsed (it may still have failed validation).
    pub manifest: Option<ShardManifest>,
    /// `permissions.secrets`, which `brok-sdk` does not know yet and brok reads beside the manifest.
    pub secrets: Vec<String>,
    /// The `version` as written, when it is valid SemVer (a manifest without one has no version to report).
    pub version: Option<String>,
}

/// The rules about the package as a tree.
pub fn package(inventory: &Inventory, out: &mut Outcomes<'_>) {
    for problem in &inventory.problems {
        match problem {
            Problem::NotUtf8(path) => out.fail("pkg.path-names", Some(path), "The name is not valid UTF-8."),
            Problem::Limit(what) => out.fail("pkg.limits", None, format!("The package is too large to check: {what}.")),
            Problem::Unreadable { path, message } => {
                out.error("pkg.limits", format!("Cannot list `{path}`: {message}."));
            }
        }
    }
    let mut lower: BTreeMap<String, &str> = BTreeMap::new();
    for item in &inventory.items {
        let path = item.path.as_str();
        match item.kind {
            ItemKind::Link => {
                out.fail("pkg.symlink", Some(path), "This is a link (symbolic link, junction or reparse point).")
            }
            ItemKind::Other => out.fail("pkg.special-file", Some(path), "This is not a regular file or directory."),
            ItemKind::File(_) | ItemKind::Dir => {}
        }
        if path.contains('\\') {
            out.fail("pkg.path-names", Some(path), "The name contains a backslash.");
        } else if path.chars().any(char::is_control) {
            out.fail("pkg.path-names", Some(path), "The name contains a control character.");
        }
        if let Some(first) = lower.insert(path.to_lowercase(), path) {
            out.fail("pkg.case-collision", Some(path), format!("It differs from `{first}` only in letter case."));
        }
    }
}

/// Reads and parses `shard.json`, reporting the rules about its text. `None` when there is nothing to parse.
pub fn load_manifest(root: &std::path::Path, inventory: &Inventory, out: &mut Outcomes<'_>) -> Loaded {
    let dependent = [
        "manifest.json",
        "manifest.unknown-field",
        "manifest.schema",
        "manifest.version",
        "manifest.name",
        "manifest.entrypoint",
        "manifest.paths",
        "manifest.permissions",
        "manifest.topics",
        "manifest.build",
        "manifest.secrets",
        "manifest.other",
        "manifest.size",
    ];
    let skip = |out: &mut Outcomes<'_>, why: &str| {
        for id in dependent {
            out.not_run(id, why);
        }
    };
    let size = match inventory.get(MANIFEST_FILE).map(|item| item.kind) {
        Some(ItemKind::File(size)) => size,
        Some(_) => {
            out.fail("manifest.present", Some(MANIFEST_FILE), "shard.json is not a regular file.");
            skip(out, "shard.json is not a regular file");
            return Loaded::default();
        }
        None => {
            out.fail("manifest.present", None, "There is no shard.json at the root of the package.");
            skip(out, "there is no shard.json");
            return Loaded::default();
        }
    };
    if size > MAX_MANIFEST_BYTES {
        out.fail(
            "manifest.size",
            Some(MANIFEST_FILE),
            format!("shard.json is {size} bytes, more than {MAX_MANIFEST_BYTES}."),
        );
        skip(out, "shard.json is too large to read");
        return Loaded::default();
    }
    let text = match std::fs::read(root.join(MANIFEST_FILE)).map(String::from_utf8) {
        Ok(Ok(text)) => text,
        Ok(Err(_)) => {
            out.fail("manifest.json", Some(MANIFEST_FILE), "shard.json is not valid UTF-8.");
            skip(out, "shard.json is not valid UTF-8");
            return Loaded::default();
        }
        Err(e) => {
            for id in dependent {
                out.error(id, format!("Cannot read shard.json: {e}."));
            }
            return Loaded::default();
        }
    };
    let mut value: Value = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(value) => value,
        Err(e) => {
            out.fail("manifest.json", Some(MANIFEST_FILE), format!("shard.json is not valid JSON: {e}."));
            skip(out, "shard.json is not valid JSON");
            return Loaded::default();
        }
    };
    let Some(object) = value.as_object_mut() else {
        out.fail("manifest.schema", Some(MANIFEST_FILE), "shard.json must be a JSON object.");
        skip(out, "shard.json is not an object");
        return Loaded::default();
    };

    // The version is checked on its own, then replaced, so that the other rules still see the rest.
    let mut valid_version = None;
    match object.get("version").and_then(Value::as_str) {
        Some(version) => {
            if let Err(e) = semver::Version::parse(version) {
                out.fail("manifest.version", Some(MANIFEST_FILE), format!("version `{version}` is not SemVer: {e}."));
                object.insert("version".into(), Value::String("0.0.0".into()));
            } else {
                valid_version = Some(version.to_owned());
            }
        }
        None => {
            out.fail("manifest.version", Some(MANIFEST_FILE), "version is missing or is not a string.");
            object.insert("version".into(), Value::String("0.0.0".into()));
        }
    }
    let secrets = take_secrets(object, out);

    let manifest = match serde_json::from_value::<ShardManifest>(value) {
        Ok(manifest) => Some(manifest),
        Err(e) => {
            let message = e.to_string();
            let id = if message.contains("unknown field") { "manifest.unknown-field" } else { "manifest.schema" };
            out.fail(id, Some(MANIFEST_FILE), format!("shard.json does not match the schema: {message}."));
            for id in [
                "manifest.name",
                "manifest.entrypoint",
                "manifest.paths",
                "manifest.permissions",
                "manifest.topics",
                "manifest.build",
                "manifest.other",
            ] {
                out.not_run(id, "shard.json does not match the schema");
            }
            None
        }
    };
    if let Some(manifest) = &manifest
        && let Err(brok_sdk::ManifestError::Invalid(errors)) = manifest.validate()
    {
        for error in errors {
            out.fail(classify(&error), Some(MANIFEST_FILE), format!("{}.", error.trim_end_matches('.')));
        }
    }
    Loaded { manifest, secrets, version: valid_version }
}

/// Which rule an error of `brok-sdk`'s validation belongs to. An error this does not know goes to `manifest.other`:
/// the rule itself stays in `brok-sdk`.
fn classify(error: &str) -> &'static str {
    if error.contains("must be a relative path")
        || error.contains("must not escape")
        || error.ends_with("must not be empty") && !error.starts_with("build.command")
    {
        "manifest.paths"
    } else if error.starts_with("name ") {
        "manifest.name"
    } else if error.starts_with("a shard needs")
        || error.starts_with("`build` and `releases`")
        || error.starts_with("topic permissions")
        || error.starts_with("runtime")
    {
        "manifest.entrypoint"
    } else if error.starts_with("permissions.") {
        "manifest.permissions"
    } else if error.starts_with("publishes_to") {
        "manifest.topics"
    } else if error.starts_with("build.") || error.starts_with("releases") {
        "manifest.build"
    } else {
        "manifest.other"
    }
}

/// Takes `permissions.secrets` out of the manifest (the SDK rejects fields it does not know) and checks the names.
fn take_secrets(object: &mut serde_json::Map<String, Value>, out: &mut Outcomes<'_>) -> Vec<String> {
    let Some(permissions) = object.get_mut("permissions").and_then(Value::as_object_mut) else { return Vec::new() };
    let Some(secrets) = permissions.remove("secrets") else { return Vec::new() };
    let Value::Array(items) = secrets else {
        out.fail("manifest.secrets", Some(MANIFEST_FILE), "permissions.secrets must be a list of names.");
        return Vec::new();
    };
    let mut names = Vec::new();
    for item in items {
        match item.as_str() {
            Some(name)
                if (1..=128).contains(&name.len())
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) =>
            {
                names.push(name.to_owned());
            }
            _ => out.fail(
                "manifest.secrets",
                Some(MANIFEST_FILE),
                format!("permissions.secrets: {item} is not a valid secret name."),
            ),
        }
    }
    names.sort();
    names.dedup();
    names
}

/// The rules that compare the manifest with the package.
pub fn consistency(manifest: &ShardManifest, inventory: &Inventory, out: &mut Outcomes<'_>) {
    // entrypoint
    match &manifest.entrypoint {
        None => {
            out.not_applicable("entrypoint.available", "the shard has no entrypoint (skills only)");
            out.not_applicable("entrypoint.in-package", "the shard has no entrypoint (skills only)");
        }
        Some(_) if !inventory.complete => {
            let why = "the package listing is incomplete";
            out.not_run("entrypoint.available", why);
            out.not_run("entrypoint.in-package", why);
        }
        Some(entrypoint) => {
            let present = inventory.is_file(entrypoint)
                || (cfg!(windows) || manifest.runtime.command().is_empty())
                    && inventory.is_file(&format!("{entrypoint}.exe"));
            let produced = manifest.build.is_some() || !manifest.releases.is_empty();
            if !present && !produced {
                out.fail(
                    "entrypoint.available",
                    Some(entrypoint),
                    format!("`{entrypoint}` is not in the package, and neither `build` nor `releases` produces it."),
                );
            }
            if !present {
                out.fail("entrypoint.in-package", Some(entrypoint), format!("`{entrypoint}` is not in the package."));
            }
        }
    }
    // build.command is only read
    match &manifest.build {
        Some(build) => {
            if let Some(program) = build.command.first() {
                let name = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
                let name = name.strip_suffix(".exe").unwrap_or(&name);
                if SHELLS.contains(&name) {
                    out.fail("build.shell", Some(MANIFEST_FILE), format!("build.command starts `{program}`, a shell."));
                }
            }
        }
        None => out.not_applicable("build.shell", "the manifest has no build"),
    }
    // skills
    if manifest.skills.is_empty() {
        out.not_applicable("skills.directory", "the manifest declares no skills");
    } else if !inventory.complete {
        out.not_run("skills.directory", "the package listing is incomplete");
    } else {
        for dir in &manifest.skills {
            let dir = dir.trim_end_matches('/');
            match inventory.get(dir).map(|item| item.kind) {
                Some(ItemKind::Dir) => {
                    let has_skill = inventory.files_under(dir).any(|item| {
                        item.path.strip_prefix(dir).and_then(|rest| rest.strip_prefix('/')).is_some_and(|rest| {
                            let mut parts = rest.split('/');
                            matches!((parts.next(), parts.next(), parts.next()), (Some(_), Some("SKILL.md"), None))
                        })
                    });
                    if !has_skill {
                        out.fail("skills.directory", Some(dir), format!("`{dir}` has no `<name>/SKILL.md`."));
                    }
                }
                _ => out.fail(
                    "skills.directory",
                    Some(dir),
                    format!("`{dir}` is declared in `skills` and is not a directory of the package."),
                ),
            }
        }
    }
    // platforms
    if manifest.releases.is_empty() {
        out.not_applicable("platform.targets", "the manifest has no releases");
    }
    for key in manifest.releases.keys() {
        if let Some((os, arch)) = key.split_once('-')
            && !(KNOWN_OS.contains(&os) && KNOWN_ARCH.contains(&arch))
        {
            out.fail(
                "platform.targets",
                Some(MANIFEST_FILE),
                format!("releases key `{key}` is not a platform brok names (`{os}` and `{arch}`)."),
            );
        }
    }
}

/// The rules about what the manifest asks for.
pub fn permissions(manifest: &ShardManifest, secrets: &[String], out: &mut Outcomes<'_>) {
    let p = &manifest.permissions;
    let write_root = p.filesystem.write.iter().find(|w| w.trim_matches(['.', '/']).is_empty());
    let shell =
        p.process.iter().find(|program| SHELLS.contains(&program.to_ascii_lowercase().trim_end_matches(".exe")));
    let subscribes_all = manifest.subscribes_to.iter().any(|t| t.as_str() == "*");
    let sensitive: Vec<&str> = [
        (p.network, "network access"),
        (!p.process.is_empty(), "running programs"),
        (!p.env.is_empty(), "environment variables"),
        (!secrets.is_empty(), "secrets"),
        (!p.filesystem.write.is_empty(), "writing files"),
    ]
    .into_iter()
    .filter_map(|(asked, name)| asked.then_some(name))
    .collect();

    if !manifest.has_process() {
        let mut unused = sensitive.clone();
        if !p.filesystem.read.is_empty() {
            unused.push("reading files");
        }
        if !unused.is_empty() {
            out.fail(
                "perm.unused",
                Some(MANIFEST_FILE),
                format!("The shard runs no process but asks for {}.", unused.join(", ")),
            );
        }
        for id in ["perm.fs-write-root", "perm.process-shell", "perm.subscribe-all", "perm.rationale"] {
            out.not_applicable(id, "the shard runs no process (skills only)");
        }
        return;
    }
    out.not_applicable("perm.unused", "the shard has a process");
    if let Some(path) = write_root {
        out.fail(
            "perm.fs-write-root",
            Some(MANIFEST_FILE),
            format!("permissions.filesystem.write has `{path}`, the whole workspace."),
        );
    }
    if let Some(program) = shell {
        out.fail("perm.process-shell", Some(MANIFEST_FILE), format!("permissions.process has `{program}`, a shell."));
    }
    if subscribes_all {
        out.fail("perm.subscribe-all", Some(MANIFEST_FILE), "subscribes_to has `*`, every topic of the workspace.");
    }
    let explained = manifest.purpose.as_deref().is_some_and(|purpose| !purpose.trim().is_empty());
    if !sensitive.is_empty() && !explained {
        out.fail(
            "perm.rationale",
            Some(MANIFEST_FILE),
            format!("The shard asks for {} and has no `purpose`.", sensitive.join(", ")),
        );
    }
}

/// The rules about what the catalog shows.
pub fn metadata(manifest: &ShardManifest, out: &mut Outcomes<'_>) {
    if manifest.description.trim().is_empty() {
        out.fail("meta.description", Some(MANIFEST_FILE), "The manifest has no description.");
    }
    match manifest.license.as_deref().map(str::trim) {
        None | Some("") => out.fail("meta.license", Some(MANIFEST_FILE), "The manifest has no license."),
        Some(license) if !license.chars().all(|c| c.is_ascii_alphanumeric() || " .+-()".contains(c)) => {
            out.fail("meta.license", Some(MANIFEST_FILE), format!("`{license}` is not an SPDX license expression."));
        }
        Some(_) => {}
    }
    if !manifest.repository.as_deref().is_some_and(|url| url.starts_with("https://") && url.len() > "https://".len()) {
        out.fail("meta.repository", Some(MANIFEST_FILE), "The manifest has no https `repository`.");
    }
    if manifest.brok.is_none() {
        out.fail("meta.brok", Some(MANIFEST_FILE), "The manifest does not declare the `brok` versions it works with.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Item;
    use crate::model::Status;
    use crate::ruleset;

    /// A listing written by hand: some file systems cannot hold these packages, so they are not made on disk.
    fn listing(paths: &[&str]) -> Inventory {
        let items = paths.iter().map(|path| Item { path: (*path).to_owned(), kind: ItemKind::File(1) }).collect();
        Inventory { items, problems: Vec::new(), complete: true }
    }

    fn failed_ids(inventory: &Inventory) -> Vec<String> {
        let mut out = Outcomes::new(ruleset::baseline().rules_of("default").unwrap());
        package(inventory, &mut out);
        out.into_findings().into_iter().filter(|f| f.status == Status::Failed).map(|f| f.rule_id).collect()
    }

    #[test]
    fn names_that_differ_only_in_case_collide() {
        assert_eq!(failed_ids(&listing(&["README.md", "Readme.md", "other"])), ["pkg.case-collision"]);
        assert!(failed_ids(&listing(&["a", "b"])).is_empty());
    }

    #[test]
    fn control_characters_and_backslashes_in_names_are_findings() {
        assert_eq!(failed_ids(&listing(&["bad\u{7}name"])), ["pkg.path-names"]);
        assert_eq!(failed_ids(&listing(&["a\\b"])), ["pkg.path-names"]);
    }
}
