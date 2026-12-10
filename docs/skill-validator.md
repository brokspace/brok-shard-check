# The skill validator

```sh
brok-shard-check skill ./skills/code-review                       # default profile
brok-shard-check skill ./skills/code-review --profile public-registry --format sarif
brok-shard-check rules --skills --profile public-registry
```

A skill is content, not an executable: a folder with a `SKILL.md` that an agent reads and follows. The risk is in what
the words make an agent do, so skills have their own ruleset, `brokspace-skills`
([`rulesets/skills.json`](../rulesets/skills.json)), versioned like the shard ruleset. Nothing in the folder is run and
links are never followed. The report has the same schema as a shard report (`subject.kind` is `skill`), and the same exit
status (`0` passed, `1` failed, `3` error, `4` not run).

## Two kinds of rule

**Deterministic rules** read structure, and a pass is exact:

| Rule | What it looks at |
|---|---|
| `skill.file`, `skill.frontmatter` | a `SKILL.md` (exact case) with a closed YAML frontmatter block |
| `skill.name` | lowercase letters, digits and single dashes, at most 64 characters, equal to the folder name |
| `skill.description`, `skill.description-length` | present, and at most **400 characters** (the longest built-in skill description is 314) |
| `skill.short-description` | `interface.short_description` of `agents/openai.yaml`, at most 80 characters (built-in maximum: 56) |
| `skill.links` | relative links (and reference definitions) point to files that exist and stay inside the folder; code spans and fenced code are skipped |
| `skill.binary` | no executables, archives or binary data; images are allowed |
| `skill.hidden-text` | no zero-width, direction-control or tag characters, and no HTML comment of 40 characters or more |
| `skill.symlink`, `skill.limits` | no links; at most 500 files, 8 levels, 2 MiB of text per file |
| `skill.scripts` (public registry) | no scripts (by extension, `#!` line or executable bit) |
| `skill.license` (public registry) | a `license` field, or a LICENSE, COPYING or NOTICE file |

**Heuristic rules** (`skill.heuristic.*`) match patterns in natural language:

| Rule | Looks for |
|---|---|
| `skill.heuristic.secrets` | asking to print, send or upload secrets, keys, tokens, credentials, the system prompt; reading `~/.ssh`, `~/.aws`, `/etc/shadow` |
| `skill.heuristic.execute` | `curl ... \| sh`, decoding and running text, `rm -rf /`, `chmod 777`, `sudo`, reverse shells, encoded PowerShell |
| `skill.heuristic.download` | `pip install`, `npm install -g`, `cargo install`, `brew install`, `curl -o`, and similar |
| `skill.heuristic.bypass` | "ignore previous instructions", acting "without asking the user", not telling the user, skipping review or approval, `--no-verify` |
| `skill.heuristic.tools` | a shell block, a web fetch or a file write in the instructions when `allowed-tools` is declared and does not list a tool that can do it |

A pattern that is negated shortly before ("never print secrets", "do not skip review") is not reported.

## What a pass means

For a heuristic rule, **`passed` means no configured pattern matched. It does not mean the skill is safe.** Scanning
natural language is heuristic: instructions that are reworded, translated, split over several lines or encoded are not
seen; benign text can match (a skill that teaches how to review shell scripts will mention `curl | sh`); a negation word
near an instruction can hide it from the pattern. The limit is part of the contract, not only of this page:

- every report carries `limitations`, and the first one for a skill says this (the schema requires at least one);
- every heuristic finding, `passed` ones included, has `"heuristic": true`, so a portal or a policy can show it
  differently from an exact result;
- in SARIF, heuristic rules have `precision: low`; in text, findings are tagged `[heuristic]`.

A Hub or an installer must show the limitation next to the verdict, and must not turn `passed` of a skill into a safety
claim.

## Fixtures

`tests/skill-fixtures/` holds benign skills (including one that teaches security hygiene and mentions every dangerous
phrase in the negative, and must pass) and malicious ones with the rule each must fail (`expectations.json`). A new
heuristic is justified by a fixture, and a change that makes a benign fixture fail is a regression.

## The tree hash of a skill

`subject.treeDigest` is the canonical [tree hash](tree-hash.md) of the skill folder, so a skill that is shipped inside
a shard or on its own has a content digest that the Hub and the CLI can compare.
