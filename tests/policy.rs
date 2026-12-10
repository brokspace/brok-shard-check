//! The public vectors of the `hub-policy` ruleset (`vectors/hub-policy-v1.json`): the local verdict must be the one
//! the vectors say, which is what the Hub gives for the same evidence.

use brok_shard_check::policy::{HubRuleset, PolicyInput, ReportFacts, evaluate, policy_passed_for};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/hub-policy-v1.json")).unwrap()
}

#[test]
fn every_vector_gives_its_verdict() {
    let ruleset = HubRuleset::bundled();
    let vectors = vectors();
    assert_eq!(vectors["ruleset"]["version"], ruleset.version.as_str());
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 25);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input: PolicyInput =
            serde_json::from_value(case["input"].clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let verdict = evaluate(&input, &ruleset);
        let decision = serde_json::to_value(verdict.decision).unwrap();
        assert_eq!(decision, case["expect"]["decision"], "{name}");
        assert_eq!(verdict.tier, case["expect"]["tier"].as_str().unwrap(), "{name}");
        let codes: Vec<&str> = verdict.reasons.iter().map(|r| r.code.as_str()).collect();
        let want: Vec<&str> =
            case["expect"]["reasons"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
        assert_eq!(codes, want, "{name}");
    }
}

#[test]
fn hub_policy_passed_is_reproduced() {
    let ruleset = HubRuleset::bundled();
    for case in vectors()["policyPassed"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let report: ReportFacts = serde_json::from_value(case["report"].clone()).unwrap();
        let got = policy_passed_for(&report, case["versionDigest"].as_str().unwrap(), &ruleset);
        assert_eq!(got, case["expect"].as_bool().unwrap(), "{name}");
    }
}

#[test]
fn an_unknown_moderation_word_is_not_silently_accepted() {
    let bad = serde_json::json!({"versionModeration": "nonsense", "digest": "x", "sources": []});
    assert!(serde_json::from_value::<PolicyInput>(bad).is_err());
}
