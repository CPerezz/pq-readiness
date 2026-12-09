//! The builder on the fixture registry: every relation's variants are exactly what the rules give for that link
//! (links share variant sets only when nothing the rules read differs), and the snapshot round-trips the loader.

use pqready::{build, dataset::Dataset, rules::Rules};

#[test]
fn every_relation_gets_the_variants_of_its_own_link() {
    let out = std::env::temp_dir().join(format!("pqready-build-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let b = build::build(&build::Opts {
        registry_db: "spec/fixture/registry.db".into(),
        families: Some("spec/fixture/code_family.csv.gz".into()),
        links: Some("links.tsv".into()),
        rules: "rules.toml".into(),
        out: out.clone(),
        any_branch: false,
        now_secs: 1_796_774_400,
    })
    .unwrap();
    let ds = Dataset::load(&b.dir, None).unwrap();
    let rules = Rules::from_toml(&std::fs::read_to_string("rules.toml").unwrap()).unwrap();
    let s = &ds.snapshot;
    let mut checked = 0;
    for (key, rels) in &s.relations {
        for r in rels {
            let f = &s.findings[r.finding];
            assert_eq!(s.variants[r.v], rules.variants(r.kind, r.role.as_deref(), f), "{key} -> {}", f.id);
            checked += 1;
        }
    }
    assert!(checked > 50);
    // The fixture holds a token and a non-token card of the same pattern and severity, which must differ.
    let token = s.findings.iter().find(|f| f.id.starts_with("dai-")).unwrap();
    let other = s.findings.iter().find(|f| f.id.starts_with("morpho-")).unwrap();
    assert_eq!((token.pattern.as_str(), token.severity.as_str(), token.token), (other.pattern.as_str(), other.severity.as_str(), !other.token));
    std::fs::remove_dir_all(&out).unwrap();
}

/// A release is never rewritten: building the same inputs later makes a new release and leaves the published one
/// as it was; publishing refuses a release not newer than the live one; a rollback is a reissue, published like
/// any release.
#[test]
fn releases_are_never_rewritten_and_a_rollback_is_a_reissue() {
    let out = std::env::temp_dir().join(format!("pqready-release-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let key = std::path::Path::new("spec/test-signing.key");
    let pk = std::fs::read_to_string("spec/test-signing.pub").unwrap();
    let opts = |now| build::Opts {
        registry_db: "spec/fixture/registry.db".into(),
        families: Some("spec/fixture/code_family.csv.gz".into()),
        links: Some("links.tsv".into()),
        rules: "rules.toml".into(),
        out: out.clone(),
        any_branch: false,
        now_secs: now,
    };
    let a = build::build(&opts(1_796_774_400)).unwrap();
    build::publish(&out, &a.release, Some(key), Some(pk.trim()), true).unwrap();
    let published = std::fs::read(a.dir.join("manifest.json")).unwrap();
    let b = build::build(&opts(1_796_860_800)).unwrap();
    assert_ne!(a.release, b.release);
    assert_eq!(a.manifest.version, b.manifest.version);
    assert_eq!(std::fs::read(a.dir.join("manifest.json")).unwrap(), published);
    assert!(Dataset::load(&out.join("current"), Some(pk.trim())).is_ok(), "the published release still verifies");
    build::publish(&out, &b.release, Some(key), Some(pk.trim()), true).unwrap();
    assert!(build::publish(&out, &a.release, Some(key), None, true).is_err(), "an older serial is refused");
    let back = build::reissue(&out, &a.release, 1_796_947_200).unwrap();
    build::publish(&out, &back, Some(key), Some(pk.trim()), true).unwrap();
    let live = Dataset::load(&out.join("current"), Some(pk.trim())).unwrap();
    assert_eq!(live.manifest.version, a.manifest.version);
    assert!(live.manifest.serial > b.manifest.serial);
    let again = build::reissue(&out, &a.release, 1_797_033_600).unwrap();
    assert!(build::publish(&out, &again, Some(key), Some("00".repeat(32).as_str()), true).is_err(), "a key wallets do not pin is refused");
    assert_eq!(Dataset::load(&out.join("current"), None).unwrap().manifest.serial, live.manifest.serial, "and nothing is published");
    std::fs::remove_dir_all(&out).unwrap();
}
