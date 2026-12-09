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
        facts: Some("facts.tsv".into()),
        curated: Some("curated/findings.sql".into()),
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
    // The tracked sample release is what the tracked inputs build, so the vectors speak for today's rules.
    assert_eq!(
        std::fs::read(b.dir.join("manifest.json")).unwrap(),
        std::fs::read("spec/fixture/data/current/manifest.json").unwrap(),
        "spec/fixture is stale: run `sh spec/make-fixture.sh`, then `UPDATE_VECTORS=1 cargo test --test vectors`"
    );
    std::fs::remove_dir_all(&out).unwrap();
}

/// A release is never rewritten: building the same inputs later makes a new release and leaves the published one
/// as it was; publishing refuses a release a pinning client would refuse (unsigned, signed by another key, expired,
/// not newer than the live one); a rollback is a reissue, published like any release.
#[test]
fn releases_are_never_rewritten_and_a_rollback_is_a_reissue() {
    let out = std::env::temp_dir().join(format!("pqready-release-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let keys = [std::path::PathBuf::from("spec/test-signing.key")];
    let pk = std::fs::read_to_string("spec/test-signing.pub").unwrap();
    let pk = pk.trim();
    let opts = |now| build::Opts {
        registry_db: "spec/fixture/registry.db".into(),
        families: Some("spec/fixture/code_family.csv.gz".into()),
        links: Some("links.tsv".into()),
        facts: Some("facts.tsv".into()),
        curated: Some("curated/findings.sql".into()),
        rules: "rules.toml".into(),
        out: out.clone(),
        any_branch: false,
        now_secs: now,
    };
    let publish = |release: &str, keys: &[std::path::PathBuf], pubkeys: Option<&str>, allow_stale: bool| {
        build::publish(&out, &build::PublishOpts { release, keys, pubkeys, ack: true, unsigned: false, allow_stale })
    };
    let a = build::build(&opts(1_796_774_400)).unwrap();
    publish(&a.release, &keys, Some(pk), true).unwrap();
    let published = std::fs::read(a.dir.join("manifest.signed.json")).unwrap();
    let b = build::build(&opts(1_796_860_800)).unwrap();
    assert_ne!(a.release, b.release);
    assert_eq!(build::newest(&out).as_deref(), Some(b.release.as_str()), "publish takes the newest release by default");
    assert_eq!(a.manifest.version, b.manifest.version);
    assert_eq!(std::fs::read(a.dir.join("manifest.signed.json")).unwrap(), published);
    assert!(Dataset::load(&out.join("current"), Some(pk)).is_ok(), "the published release still verifies");
    assert!(publish(&b.release, &[], None, true).is_err(), "an unsigned release is refused");
    assert!(publish(&b.release, &keys, None, true).is_err(), "signing without the pinned keys to check against is refused");
    let forever = build::reissue(&out, &a.release, 4_102_444_800).unwrap();
    assert!(publish(&forever, &keys, Some(pk), false).is_err(), "a release that expires in 2100 is refused");
    assert!(!out.join(&forever).join("manifest.signed.json").exists(), "and nothing is signed for it");
    assert!(publish(&b.release, &keys, Some(&"00".repeat(32)), true).is_err(), "a key wallets do not pin is refused");
    let stale = build::reissue(&out, &a.release, 1_700_000_000).unwrap();
    assert!(publish(&stale, &keys, Some(pk), false).is_err(), "an expired release is refused");
    publish(&b.release, &keys, Some(pk), true).unwrap();
    assert!(publish(&a.release, &keys, Some(pk), true).is_err(), "an older serial is refused");
    let back = build::reissue(&out, &a.release, pqready::real_now_secs()).unwrap();
    publish(&back, &keys, Some(pk), false).unwrap();
    let live = Dataset::load(&out.join("current"), Some(pk)).unwrap();
    assert_eq!(live.manifest.version, a.manifest.version);
    assert!(live.manifest.serial > b.manifest.serial);
    let other = std::env::temp_dir().join(format!("pqready-release-test-{}.key", std::process::id()));
    let _ = std::fs::remove_file(&other);
    let other_pk = pqready::sign::keygen(&other).unwrap();
    let rotating = build::reissue(&out, &back, pqready::real_now_secs()).unwrap();
    publish(&rotating, &[keys[0].clone(), other.clone()], Some(&other_pk), false).unwrap();
    assert!(Dataset::load(&out.join("current"), Some(pk)).is_ok() && Dataset::load(&out.join("current"), Some(&other_pk)).is_ok(), "both keys sign during a rotation");
    std::fs::remove_dir_all(&out).unwrap();
    std::fs::remove_file(&other).unwrap();
}
