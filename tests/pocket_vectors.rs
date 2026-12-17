//! The shared Pocket Context vectors of brok's `brok-pocket` (`vectors/pockets/README.md`) against this checker's own
//! implementation: valid pockets compile to the expected `pocket.json` bytes, invalid ones give exactly the expected
//! problem codes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use brok_shard_check::pockets;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/pockets")
}

fn vectors(kind: &str) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> =
        std::fs::read_dir(root().join(kind)).unwrap().map(|e| e.unwrap().path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    assert!(!dirs.is_empty());
    dirs
}

fn expected_codes(dir: &Path) -> BTreeSet<String> {
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.with_extension("json")).unwrap()).unwrap();
    json["codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect()
}

#[test]
fn valid_vectors_compile_to_the_expected_bytes() {
    for dir in vectors("valid") {
        let name = dir.file_name().unwrap().to_str().unwrap();
        let report = pockets::check_dir(&dir);
        assert!(report.is_ok(), "{name}: {:?}", report.all_problems().collect::<Vec<_>>());
        let json = report.pockets[0].model.as_ref().unwrap().to_json();
        assert_eq!(json, std::fs::read_to_string(dir.join("pocket.json")).unwrap(), "{name}");
    }
}

#[test]
fn invalid_vectors_give_exactly_the_expected_codes() {
    for dir in vectors("invalid") {
        let name = dir.file_name().unwrap().to_str().unwrap();
        let report = pockets::check_dir(&dir);
        let found: BTreeSet<String> = report.all_problems().map(|p| p.code.to_owned()).collect();
        assert_eq!(found, expected_codes(&dir), "{name}: {:?}", report.all_problems().collect::<Vec<_>>());
        for problem in report.all_problems() {
            assert!(!problem.message.is_empty() && !problem.path.contains('\\'), "{name}: {problem:?}");
        }
    }
}

#[test]
fn every_problem_code_has_a_vector_and_a_rule() {
    let covered: BTreeSet<String> = vectors("invalid").iter().flat_map(|d| expected_codes(d)).collect();
    let source = include_str!("../src/pockets.rs");
    let module = &source[source.find("pub mod codes").unwrap()..source.find("/// One problem found").unwrap()];
    let ids: Vec<String> = brok_shard_check::ruleset::baseline().rules.iter().map(|r| r.id.clone()).collect();
    for line in module.lines().filter(|l| l.contains("pub const")) {
        let code = line.split('"').nth(1).unwrap();
        // `io` needs a file the system refuses to read: not something a vector can hold.
        if code != "io" {
            assert!(covered.contains(code), "no vector for `{code}`");
        }
        assert!(ids.iter().any(|id| id == pockets::rule_of(code)), "`{code}` maps to no rule");
    }
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }
    out
}

/// The copy is byte-equal to brok's vectors, when a brok checkout is given.
#[test]
fn the_copy_matches_brok_when_given() {
    let Some(brok) = std::env::var_os("BROK_POCKET_VECTORS") else { return };
    let mut ours = files(&root());
    ours.remove("SOURCE");
    assert_eq!(ours, files(Path::new(&brok)), "vectors/pockets differs from {brok:?}: copy it again");
}
