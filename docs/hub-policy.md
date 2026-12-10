# The Hub installation policy, reproduced locally

The Shard Hub decides whether a version may be installed with a **public, versioned, pure** ruleset (`hub-policy`, in
`rulesets/hub-policy.json`; the Hub serves the same document at `/api/v1/policy/ruleset`). The same evidence gives the
same verdict in the Hub, in the CLI and on a laptop. This checker reproduces it:

```sh
# Save the Hub's answer for a version (a public read), then:
brok-shard-check policy --input install.json [--observed-digest sha256:...] [--attestation-result result.json]
```

Exit status: 0 `allow`, 5 `warn`, 1 `deny`, 6 the Hub's own verdict in the input is **not** reproduced (a Hub bug, a stale
ruleset or a tampered answer), 3 an error.

`--attestation-result` takes the JSON output of [`verify-attestation`](attestation.md) run locally. It replaces the Hub's
claim about the signature and provenance with the local result, so a client does not have to take the Hub's word for them:
a verified signature about the same digest, and provenance only when the statement is SLSA provenance.

## The rules (ruleset 1.0.0)

A verdict is a list of reasons; any `deny` reason makes it `deny`, otherwise any reason makes it `warn`, otherwise `allow`.

| Code | Severity | When |
|---|---|---|
| `blocked` | deny | the version is blocked |
| `quarantined` | deny | the version or the package is quarantined |
| `suspended`, `delisted` | deny | the package is suspended or removed |
| `digest_changed` | deny | the artifact the caller holds is not the digest recorded for this version |
| `no_sources` | deny | no distribution source is recorded |
| `no_analysis` | warn | no analysis recorded |
| `analysis_failed`, `analysis_error` | warn | the analysis failed or could not finish |
| `analysis_digest_mismatch` | warn | the analysis is about another artifact |
| `checker_stale` | warn | the checker is older than the ruleset's `minCheckerVersion` (or its version is missing or not SemVer) |
| `ruleset_unknown` | warn | the analysis was judged against another ruleset version |
| `missing_signature`, `missing_provenance`, `policy_not_passed` | deny | official packages only |

`Hub Policy Passed` (`policy_passed_for`) is a passing report about this very digest, from a checker at least the minimum,
judged against this ruleset version.

A `warn` verdict means "required evidence is missing". It is **not** "safe", and `allow` is not "safe" either: it says
which published rules the evidence meets. A missing signal is "not verified".

## Vectors

`vectors/hub-policy-v1.json` holds the inputs and the expected decision, tier and reason codes (in order) of 27 cases and 7
`Hub Policy Passed` cases. They are append-only for a ruleset version, run in `tests/policy.rs`, and are meant to be run
by any other implementation (the Hub runs the same cases against its own function).
