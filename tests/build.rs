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
