use pqready::{build, compose, dataset::Dataset, model::*, serve, sign};
use std::collections::HashMap;
use std::path::PathBuf;

const USAGE: &str = "pqready: post-quantum registry alerts for wallets

  pqready build --registry-db FILE --rules rules.toml --out DIR [--families code_family.csv.gz] [--links links.tsv]
                [--facts facts.tsv] [--curated curated/findings.sql] [--any-branch]
      Build a release DIR/<serial>-<version> from the registry's SQLite copy (tools/ingest.py) and the findings this
      repository keeps itself (--curated), with a diff against DIR/current. Nothing is published, and no existing
      release is touched.
  pqready reissue --data DIR [--release R]
      A new release of R's snapshot (default: the published one) with a new serial and expiry: to extend the
      expiry, or to roll back to R.
  pqready publish --data DIR [--release R] --sign-key FILE[,FILE] --pubkey HEX[,HEX] [--ack] [--unsigned]
                  [--allow-stale]
      Sign the manifest of release R (default: the newest; two keys while rotating), check it against the keys
      wallets pin, and point DIR/current at it. Refuses a release not newer than the published one or expiring
      within three days, and one whose diff needs a look unless --ack.
  pqready serve --data DIR [--addr 127.0.0.1:8080] [--pubkey HEX[,HEX]]
      Serve DIR/current; reloads it every 30 s; with --pubkey, only signed datasets.
  pqready check --data DIR (--address 0x... [--state S] [--delegate 0x...] [--intent I] | --request FILE.json)
      Print the report a wallet would get.
  pqready keygen --out FILE
      Write a new signing key and print its public key.";

fn args() -> (String, HashMap<String, String>) {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().unwrap_or_default();
    let rest: Vec<String> = it.collect();
    let mut flags = HashMap::new();
    let mut i = 0;
    while i < rest.len() {
        let k = rest[i].trim_start_matches("--").to_string();
        if rest.get(i + 1).is_some_and(|v| !v.starts_with("--")) {
            flags.insert(k, rest[i + 1].clone());
            i += 2;
        } else {
            flags.insert(k, String::new());
            i += 1;
        }
    }
    (cmd, flags)
}

fn need<'a>(f: &'a HashMap<String, String>, k: &str) -> Result<&'a String, String> {
    f.get(k).filter(|v| !v.is_empty()).ok_or_else(|| format!("missing --{k}\n\n{USAGE}"))
}

fn run() -> Result<(), String> {
    let (cmd, f) = args();
    match cmd.as_str() {
        "build" => {
            let b = build::build(&build::Opts {
                registry_db: need(&f, "registry-db")?.into(),
                families: f.get("families").map(PathBuf::from),
                links: f.get("links").map(PathBuf::from),
                facts: f.get("facts").map(PathBuf::from),
                curated: f.get("curated").map(PathBuf::from),
                rules: need(&f, "rules")?.into(),
                out: need(&f, "out")?.into(),
                any_branch: f.contains_key("any-branch"),
                now_secs: pqready::now_secs(),
            })?;
            let why = b.diff.needs_ack();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "release": b.release, "version": b.manifest.version, "serial": b.manifest.serial,
                    "registry_commit": b.manifest.registry_commit, "bytes": b.manifest.snapshot.bytes, "counts": b.manifest.counts,
                    "dir": b.dir,
                    "diff": {"against": b.diff.against, "added": b.diff.added, "removed": b.diff.removed,
                             "relevelled": b.diff.relevelled, "new_critical": b.diff.new_critical.len(),
                             "names_added": b.diff.names_added.len(), "templates_changed": b.diff.templates_changed},
                    "publish_needs_ack": why,
                    "warnings": b.warnings,
                }))
                .unwrap()
            );
            Ok(())
        }
        "reissue" => {
            let data = PathBuf::from(need(&f, "data")?);
            let live = || std::fs::read_link(data.join("current")).ok()?.file_name().map(|n| n.to_string_lossy().into_owned());
            let from = f.get("release").filter(|v| !v.is_empty()).cloned().or_else(live).ok_or("nothing is published under --data: name a release with --release")?;
            println!("{}", build::reissue(&data, &from, pqready::real_now_secs())?);
            Ok(())
        }
        "publish" => {
            let keys: Vec<PathBuf> = f.get("sign-key").map(|v| v.split(',').filter(|k| !k.is_empty()).map(PathBuf::from).collect()).unwrap_or_default();
            let data = PathBuf::from(need(&f, "data")?);
            let release = f.get("release").filter(|v| !v.is_empty()).cloned().or_else(|| build::newest(&data)).ok_or("no release under --data: run build first")?;
            let d = build::publish(
                &data,
                &build::PublishOpts {
                    release: &release,
                    keys: &keys,
                    pubkeys: f.get("pubkey").filter(|v| !v.is_empty()).map(String::as_str),
                    ack: f.contains_key("ack"),
                    unsigned: f.contains_key("unsigned"),
                    allow_stale: f.contains_key("allow-stale"),
                },
            )?;
            eprintln!("published {release}; against {:?}: added {:?}, removed {:?}, relevelled {}", d.against, d.added, d.removed, d.relevelled);
            Ok(())
        }
        "serve" => {
            let root = PathBuf::from(need(&f, "data")?);
            let addr = f.get("addr").cloned().unwrap_or_else(|| "127.0.0.1:8080".into());
            let pk = f.get("pubkey").filter(|v| !v.is_empty()).cloned();
            tokio::runtime::Runtime::new().map_err(|e| e.to_string())?.block_on(serve::serve(root, addr, pk))
        }
        "check" => {
            let ds = Dataset::load(&PathBuf::from(need(&f, "data")?).join("current"), None)?;
            let req: CheckRequest = if let Some(p) = f.get("request") {
                serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?
            } else {
                CheckRequest {
                    chain_id: 1,
                    account: Account {
                        address: need(&f, "address")?.clone(),
                        state: f.get("state").cloned(),
                        delegate: f.get("delegate").cloned(),
                        ..Default::default()
                    },
                    intent: f.get("intent").cloned(),
                    ..Default::default()
                }
            };
            println!("{}", serde_json::to_string_pretty(&compose::check(&ds.snapshot, &ds.manifest.version, &req)?).unwrap());
            Ok(())
        }
        "keygen" => {
            println!("{}", sign::keygen(&PathBuf::from(need(&f, "out")?))?);
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
