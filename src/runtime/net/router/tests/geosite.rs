use super::*;
use crate::profile::{GeoSiteKind, encode_geosite_list};

/// A directory with a mock domain database, removed when dropped.
struct DatabaseDir(PathBuf);

impl DatabaseDir {
    fn new(database: &[u8]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-router-geosite-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("geosite.dat"), database).unwrap();
        Self(root)
    }
}

impl Drop for DatabaseDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mock_database() -> Vec<u8> {
    encode_geosite_list(&[
        (
            "mock",
            &[
                (GeoSiteKind::Full, "a.example.test", &[]),
                (GeoSiteKind::Suffix, "media.example.test", &["ads"]),
                (GeoSiteKind::Keyword, "tracker", &[]),
                (GeoSiteKind::Regex, r"^cdn\d+\.example\.test$", &[]),
            ],
        ),
        ("other", &[(GeoSiteKind::Full, "other.example.test", &[])]),
    ])
}

async fn load(profile: &str, root: &Path) -> Result<(Router, LoadedRulesetSources, usize)> {
    let profile = parse_str(
        profile,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    Router::from_profile_async_with_resources(
        &profile,
        root.to_path_buf(),
        RemoteCacheOptions::default(),
        Duration::from_secs(60),
        &remote_cache::RemoteFetchPolicy::default(),
        None,
    )
    .await
}

fn request(host: &str) -> RequestMeta {
    RequestMeta {
        host: host.into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn geosite_categories_route_from_a_local_database() {
    let dir = DatabaseDir::new(&mock_database());
    let (router, sources, loaded) = load(
        "[General]\ngeosite-url = geosite.dat\n\
         [Ruleset Members]\nGEOSITE,other\n\
         [Rule]\n\
         GEOSITE,mock@ads,ADS\n\
         GEOSITE,MOCK,MOCK\n\
         RULE-SET,Members,OTHER\n\
         FINAL,DIRECT\n",
        &dir.0,
    )
    .await
    .unwrap();
    // A local database is read, not downloaded.
    assert_eq!(loaded, 0);
    let path = dir.0.canonicalize().unwrap().join("geosite.dat");
    assert_eq!(
        sources.geosite.keys().collect::<Vec<_>>(),
        [&path.to_string_lossy().into_owned()]
    );
    for (host, policy) in [
        ("video.media.example.test", "ADS"),
        ("a.example.test", "MOCK"),
        ("sub.a.example.test", "DIRECT"),
        ("tracker.example.test", "MOCK"),
        ("cdn12.example.test", "MOCK"),
        ("cdn.example.test", "DIRECT"),
        ("other.example.test", "OTHER"),
    ] {
        assert_eq!(router.match_policy(&request(host)), policy, "{host}");
    }

    let detail = router.match_detail(&request("cdn7.example.test"), None);
    assert_eq!(detail.rule_type, "DOMAIN-REGEX");
    let source = router.rule_source(&detail).unwrap();
    assert_eq!(source.line, 7);
    assert_eq!(
        source.sets,
        [crate::runtime::ControlRuleSetMatch {
            set_type: "GEOSITE".into(),
            source: "MOCK".into(),
            line: None,
            entry: r"DOMAIN-REGEX,^cdn\d+\.example\.test$".into(),
        }]
    );
    let detail = router.match_detail(&request("other.example.test"), None);
    let sets = router.rule_source(&detail).unwrap().sets;
    assert_eq!(
        sets.iter()
            .map(|set| (set.set_type.as_str(), set.line, set.entry.as_str()))
            .collect::<Vec<_>>(),
        [
            ("GEOSITE", None, "DOMAIN,other.example.test"),
            ("RULE-SET", Some(4), "GEOSITE,other"),
        ]
    );

    // Hits add up on the GEOSITE line.
    for host in ["a.example.test", "tracker.example.test"] {
        router.record_rule_use(&router.match_detail(&request(host), None));
    }
    let usage: Vec<_> = router
        .rule_declaration_usage()
        .map(|(declaration, hits)| (declaration.line, declaration.rules.clone(), hits))
        .collect();
    assert_eq!(usage[1], (7, 1..5, 2));
}

#[tokio::test]
async fn geosite_databases_that_cannot_be_used_fail_the_load() {
    let dir = DatabaseDir::new(b"\x0a\x05trunc");
    let error = load(
        "[General]\ngeosite-url = geosite.dat\n[Rule]\nGEOSITE,mock,MOCK\nFINAL,DIRECT\n",
        &dir.0,
    )
    .await
    .err()
    .unwrap();
    assert!(
        format!("{error:#}").contains("invalid GEOSITE database"),
        "{error:#}"
    );

    let dir = DatabaseDir::new(&mock_database());
    let error = load(
        "[General]\ngeosite-url = geosite.dat\n\
         [Rule]\nGEOSITE,mock,MOCK\nRULE-SET,geosite.dat,DIRECT\nFINAL,DIRECT\n",
        &dir.0,
    )
    .await
    .err()
    .unwrap();
    assert!(
        error
            .to_string()
            .contains("is the geosite-url database and cannot also be a RULE-SET source"),
        "{error:#}"
    );

    let error = load(
        "[General]\ngeosite-url = geosite.dat\n[Rule]\nGEOSITE,missing,MOCK\nFINAL,DIRECT\n",
        &dir.0,
    )
    .await
    .err()
    .unwrap();
    assert!(
        format!("{error:#}").contains("GEOSITE category `missing` is not in the database"),
        "{error:#}"
    );
}

#[test]
fn temporary_geosite_rules_are_rejected() {
    let plain = router("[Rule]\nFINAL,DIRECT\n");
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let error = plain
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "GEOSITE,mock,REJECT".into(),
            }],
            1,
            &profile,
        )
        .unwrap_err();
    assert!(error.to_string().contains("temporary GEOSITE"), "{error}");
}
