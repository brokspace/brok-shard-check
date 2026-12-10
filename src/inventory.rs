//! A bounded, read-only listing of a package directory. Nothing in it is opened or executed, and links are recorded,
//! never followed.

use std::path::Path;

use crate::treehash::{EXCLUDED_ROOT_NAME, Limits, is_link};

/// What a path in the package is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    /// A regular file of this size.
    File(u64),
    /// A directory.
    Dir,
    /// A symbolic link, junction or other reparse point.
    Link,
    /// A device, socket, FIFO or anything else.
    Other,
}

/// One path of the package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Relative path with `/` separators.
    pub path: String,
    /// What it is.
    pub kind: ItemKind,
}

/// Why a listing stopped or skipped something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// A name that is not valid UTF-8.
    NotUtf8(String),
    /// A limit was reached: the listing is incomplete.
    Limit(String),
    /// A directory could not be read: the listing is incomplete.
    Unreadable {
        /// The directory, relative to the package.
        path: String,
        /// The error of the operating system.
        message: String,
    },
}

/// The listing of a package.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    /// Every path, sorted by path.
    pub items: Vec<Item>,
    /// What went wrong while listing.
    pub problems: Vec<Problem>,
    /// Whether every path was listed. Rules that look for a file in an incomplete listing do not run.
    pub complete: bool,
}

impl Inventory {
    /// Lists `root` within `limits`. The root `.git` entry is not part of a package (tree-v1) and is left out.
    pub fn read(root: &Path, limits: &Limits) -> Self {
        let mut inventory = Self { complete: true, ..Self::default() };
        let mut files = 0usize;
        let mut total = 0u64;
        let mut stack = vec![(root.to_path_buf(), String::new(), 0usize)];
        'walk: while let Some((dir, prefix, depth)) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) => {
                    inventory.problems.push(Problem::Unreadable {
                        path: prefix.trim_end_matches('/').to_owned(),
                        message: e.to_string(),
                    });
                    inventory.complete = false;
                    continue;
                }
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    inventory.problems.push(Problem::NotUtf8(format!("{prefix}{}", name.to_string_lossy())));
                    continue;
                };
                if depth == 0 && name == EXCLUDED_ROOT_NAME {
                    continue;
                }
                let path = format!("{prefix}{name}");
                if path.len() > limits.max_path_bytes || depth + 1 > limits.max_depth {
                    inventory
                        .problems
                        .push(Problem::Limit(format!("`{path}` is deeper or longer than the limits allow")));
                    inventory.complete = false;
                    break 'walk;
                }
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
                let kind = if is_link(&meta) {
                    ItemKind::Link
                } else if meta.is_dir() {
                    ItemKind::Dir
                } else if meta.is_file() {
                    files += 1;
                    total += meta.len();
                    if files > limits.max_files {
                        inventory.problems.push(Problem::Limit(format!("more than {} files", limits.max_files)));
                        inventory.complete = false;
                        break 'walk;
                    }
                    if meta.len() > limits.max_file_bytes {
                        inventory
                            .problems
                            .push(Problem::Limit(format!("`{path}` is larger than {} bytes", limits.max_file_bytes)));
                        inventory.complete = false;
                        break 'walk;
                    }
                    if total > limits.max_total_bytes {
                        inventory.problems.push(Problem::Limit(format!(
                            "the files are larger than {} bytes in total",
                            limits.max_total_bytes
                        )));
                        inventory.complete = false;
                        break 'walk;
                    }
                    ItemKind::File(meta.len())
                } else {
                    ItemKind::Other
                };
                if kind == ItemKind::Dir {
                    stack.push((entry.path(), format!("{path}/"), depth + 1));
                }
                inventory.items.push(Item { path, kind });
            }
        }
        inventory.items.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        inventory.problems.sort_by_key(|p| format!("{p:?}"));
        inventory
    }

    /// The item at `path`, if listed.
    pub fn get(&self, path: &str) -> Option<&Item> {
        self.items.binary_search_by(|item| item.path.as_bytes().cmp(path.as_bytes())).ok().map(|i| &self.items[i])
    }

    /// Whether `path` is a regular file.
    pub fn is_file(&self, path: &str) -> bool {
        matches!(self.get(path), Some(Item { kind: ItemKind::File(_), .. }))
    }

    /// The regular files below the directory `dir` (relative, no trailing slash), sorted.
    pub fn files_under<'a>(&'a self, dir: &'a str) -> impl Iterator<Item = &'a Item> {
        let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
        self.items.iter().filter(move |item| matches!(item.kind, ItemKind::File(_)) && item.path.starts_with(&prefix))
    }
}
