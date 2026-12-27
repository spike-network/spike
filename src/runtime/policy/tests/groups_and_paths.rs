use super::*;

fn table_without_includes(source: &str) -> anyhow::Result<PolicyTable> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    PolicyTable::from_profile(&profile)
}

#[test]
fn policy_table_rejects_exact_name_collisions() {
    for (source, expected) in [
        (
            "[Proxy]\nShared = http, 127.0.0.1, 8000\n[Proxy Group]\nShared = select, DIRECT\n",
            "[Proxy Group] entry `Shared` conflicts with [Proxy] entry `Shared`",
        ),
        (
            "[Proxy]\nREJECT = http, 127.0.0.1, 8000\n",
            "[Proxy] entry `REJECT` conflicts with built-in policy `REJECT`",
        ),
        (
            "[Proxy Group]\nDIRECT = select, REJECT\n",
            "[Proxy Group] entry `DIRECT` conflicts with built-in policy `DIRECT`",
        ),
    ] {
        let error = table_without_includes(source).unwrap_err().to_string();
        assert!(error.contains("policy name collision"), "{error}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("case-insensitive"), "{error}");
    }
}

#[test]
fn proxy_entry_named_direct_keeps_builtin_direct() {
    let table = table_without_includes(
        "[Proxy]\nDIRECT = direct, interface=en1\nNode = http, 127.0.0.1, 8000\n\
         [Proxy Group]\nG = select, DIRECT, Node\n",
    )
    .unwrap();
    let direct = table.find_leaf("DIRECT").unwrap();
    assert!(matches!(direct.outbound, Outbound::Direct));
    assert!(direct.interface.is_none());
    assert_eq!(table.find_group("G").unwrap().members, ["DIRECT", "Node"]);
}

#[test]
fn case_distinct_policy_names_coexist() {
    let table = table_without_includes(
        "[Proxy]\nNode = http, 127.0.0.1, 8000\nnode = http, 127.0.0.1, 8001\n\
         direct = http, 127.0.0.1, 8002\nDirect = http, 127.0.0.1, 8003\n\
         [Proxy Group]\nProxy = select, Node, direct\nproxy = select, node, Direct\n\
         reject = select, include-other-group=proxy\n",
    )
    .unwrap();
    assert!(matches!(
        &table.find_leaf("Node").unwrap().outbound,
        Outbound::Http { port: 8000, .. }
    ));
    assert!(matches!(
        &table.find_leaf("node").unwrap().outbound,
        Outbound::Http { port: 8001, .. }
    ));
    assert!(matches!(
        &table.find_leaf("direct").unwrap().outbound,
        Outbound::Http { port: 8002, .. }
    ));
    assert!(matches!(
        &table.find_leaf("Direct").unwrap().outbound,
        Outbound::Http { port: 8003, .. }
    ));
    assert!(matches!(
        table.find_leaf("DIRECT").unwrap().outbound,
        Outbound::Direct
    ));
    assert!(table.find_leaf("NODE").is_none());
    assert_eq!(
        table.find_group("Proxy").unwrap().members,
        ["Node", "direct"]
    );
    assert_eq!(
        table.find_group("proxy").unwrap().members,
        ["node", "Direct"]
    );
    assert_eq!(
        table.find_group("reject").unwrap().members,
        ["node", "Direct"]
    );
    assert!(table.find_group("PROXY").is_none());
}

#[test]
fn group_members_resolve_by_exact_case() {
    for source in [
        "[Proxy]\nNode = http, 127.0.0.1, 8000\n[Proxy Group]\nG = select, node\n",
        "[Proxy Group]\nSource = select, DIRECT\nG = select, include-other-group=source\n",
    ] {
        let result = table_without_includes(source)
            .and_then(|table| table.validate_group_policy_references());
        assert!(result.is_err(), "{source:?}");
    }
    table_without_includes(
        "[Proxy]\nNode = http, 127.0.0.1, 8000\n[Proxy Group]\nSource = select, Node\n\
         G = select, include-other-group=Source\n",
    )
    .unwrap()
    .validate_group_policy_references()
    .unwrap();
}

#[test]
fn exact_same_namespace_names_keep_existing_last_wins_behavior() {
    let profile = parse_str(
        r#"
[Proxy]
Node = http, first.example, 8000
Node = http, second.example, 8001
[Proxy Group]
Group = select, DIRECT
Group = select, Node
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(matches!(
        &table.find_leaf("Node").unwrap().outbound,
        Outbound::Http { server, port, .. }
            if server == "second.example" && *port == 8001
    ));
    assert_eq!(table.find_group("Group").unwrap().members, ["Node"]);
    assert_eq!(table.group_order, ["Group"]);
}

#[test]
fn compile_select_group() {
    let p = parse_str(
        r#"
[Proxy]
A = http, 1.1.1.1, 80
B = socks5, 1.1.1.1, 1080
[Proxy Group]
G = select, A, B
[Rule]
FINAL,G
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&p).unwrap();
    let g = table.find_group("G").unwrap();
    assert_eq!(g.kind, GroupKind::Select);
    assert_eq!(g.members, vec!["A", "B"]);
}

#[test]
fn edited_subnet_conditions_compile_in_display_order() {
    use crate::profile::{
        group_network_conditions, parse_group_definition, replace_group_network_conditions,
        serialize_group_definition,
    };
    let original = parse_group_definition(
        "SsId,default=DIRECT,SSID:Example=DIRECT,hidden=true,SSID:Example=REJECT,cellular=REJECT,policy-path=DIRECT",
    ).unwrap();
    let mut conditions = group_network_conditions(&original).conditions;
    conditions.reverse();
    let edited = replace_group_network_conditions(&original, &conditions).unwrap();
    let body = serialize_group_definition(&edited).unwrap();
    let profile = parse_str(
        &format!("[Proxy Group]\nNetwork = {body}\n[Rule]\nFINAL,Network\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Network").unwrap();
    assert_eq!(group.subnet_conditions.len(), 4);
    assert_eq!(group.subnet_conditions[0].1, "REJECT");
    for ((expression, policy), (compiled, member)) in
        conditions.iter().zip(&group.subnet_conditions[1..])
    {
        assert_eq!(&NetworkExpression::parse(expression).unwrap(), compiled);
        assert_eq!(policy, member);
    }
    assert_eq!(group.default_member.as_deref(), Some("DIRECT"));
}

#[test]
fn compile_subnet_group_preserves_condition_order_and_members() {
    let profile = parse_str(
        r#"
[Proxy]
Wifi = http, wifi.example.test, 8080
Office = http, office.example.test, 8080
Mobile = http, mobile.example.test, 8080
Fallback = http, fallback.example.test, 8080
[Proxy Group]
Network = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, SSID:Office-*=Office
[Rule]
FINAL,Network
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Network").unwrap();
    assert_eq!(group.kind, GroupKind::Subnet);
    assert_eq!(group.members, ["Mobile", "Wifi", "Office", "Fallback"]);
    assert_eq!(group.default_member.as_deref(), Some("Fallback"));
    assert!(matches!(
        group.subnet_conditions[0].0,
        NetworkExpression::Type(crate::runtime::network::NetworkType::Cellular)
    ));
    assert!(matches!(
        group.subnet_conditions[1].0,
        NetworkExpression::Type(crate::runtime::network::NetworkType::Wifi)
    ));
    assert!(matches!(
        &group.subnet_conditions[2].0,
        NetworkExpression::Ssid(pattern) if pattern == "Office-*"
    ));
}

#[test]
fn include_all_proxies() {
    let p = parse_str(
        r#"
[Proxy]
HK = http, 1.1.1.1, 80
US = http, 1.1.1.1, 81
[Proxy Group]
Auto = url-test, include-all-proxies=true, interval=60, tolerance=50
[Rule]
FINAL,Auto
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&p).unwrap();
    let g = table.find_group("Auto").unwrap();
    assert_eq!(g.kind, GroupKind::UrlTest);
    assert!(g.members.iter().any(|m| m == "HK"));
    assert!(g.members.iter().any(|m| m == "US"));
    assert_eq!(g.interval, Duration::from_secs(60));
    assert_eq!(g.tolerance_ms, 50);
}

#[test]
fn include_all_proxies_uses_full_policy_regex_semantics() {
    let profile = parse_str(
        r#"
[Proxy]
Primary HK = http, 203.0.113.1, 80
Backup HK = http, 203.0.113.2, 80
Primary SG = http, 203.0.113.3, 80
[Proxy Group]
Auto = url-test, include-all-proxies=true, policy-regex-filter="^(?!Backup).* HK$"
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Auto").unwrap();
    assert_eq!(group.members, ["Primary HK"]);
}

#[test]
fn smart_group_parses_ordered_policy_filter_priorities() {
    let profile = parse_str(
        r#"
[Proxy]
HK Premium = http, 127.0.0.1, 8080
US Standard = http, 127.0.0.1, 8081
[Proxy Group]
Adaptive = smart, HK Premium, US Standard, policy-priority="^(?!US)HK:0.5;(?i)Standard$:1.5"
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Adaptive").unwrap();
    assert_eq!(group.kind, GroupKind::Smart);
    assert_eq!(group.smart_priorities.len(), 2);
    assert_eq!(group.smart_priority_adjustment("HK Premium"), 0.5);
    assert_eq!(group.smart_priority_adjustment("US STANDARD"), 1.5);
    assert_eq!(group.smart_priority_adjustment("hk premium"), 1.0);
    assert_eq!(group.smart_priority_adjustment("other"), 1.0);

    let cloned = group.smart_priorities[0].clone();
    assert!(Arc::ptr_eq(
        &group.smart_priorities[0].matcher,
        &cloned.matcher
    ));
}

#[test]
fn smart_include_other_group_flattens_forward_references_and_filters_members() {
    let profile = parse_str(
        r#"
[Proxy]
🇯🇵 FCLD 01 = http, 127.0.0.1, 8080
🇺🇸 FCLD 01 = http, 127.0.0.1, 8081
[Proxy Group]
🇯🇵 All = smart, include-other-group="🇯🇵 FCLD"
🇯🇵 FCLD = smart, include-other-group="☁️ FCLD", policy-regex-filter=🇯🇵
☁️ FCLD = select, 🇯🇵 FCLD 01, 🇺🇸 FCLD 01
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("🇯🇵 FCLD").unwrap().members, ["🇯🇵 FCLD 01"]);
    assert_eq!(table.find_group("🇯🇵 All").unwrap().members, ["🇯🇵 FCLD 01"]);
}

#[test]
fn smart_include_other_group_leaves_pending_provider_empty() {
    let profile = parse_str(
        r#"
[Proxy Group]
🇯🇵 FCLD = smart, include-other-group="☁️ FCLD", policy-regex-filter=🇯🇵
☁️ FCLD = select, policy-path=https://provider.example.test/fcld.list
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.find_group("🇯🇵 FCLD").unwrap().members.is_empty());
}

#[tokio::test]
async fn group_underlying_derives_every_direct_proxy_member() {
    let profile = parse_str(
        r#"
[Proxy]
Relay = socks5, relay.example.test, 1080
Hop = socks5, hop.example.test, 1080
Own = socks5, own.example.test, 1080, underlying-proxy=Hop
[Proxy Group]
Provider = select, policy-path=policy-path/nodes.list, external-policy-modifier="underlying-proxy=Hop"
Nested = select, Own
All = select, include-all-proxies=true, policy-regex-filter=^Own$, underlying-proxy=Relay
Chained = select, Own, Nested, DIRECT, REJECT, include-other-group=Provider, underlying-proxy=Relay
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(
        table.find_group("All").unwrap().members,
        ["Own (via Relay)"]
    );
    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixture_dir,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(report.ok());
    for round in 0..2 {
        if round == 1 {
            // Deriving again starts from the declared names.
            let leaves = table.leaves.len();
            table.derive_group_underlying_members().unwrap();
            assert_eq!(table.leaves.len(), leaves);
        }
        assert_eq!(
            table.find_group("Chained").unwrap().members,
            [
                "Own (via Relay)",
                "Nested",
                "DIRECT",
                "REJECT",
                "NodeA (via Relay)",
                "NodeB (via Relay)",
            ]
        );
    }
    // The declared policies and nested groups keep their own settings.
    assert_eq!(table.find_group("Nested").unwrap().members, ["Own"]);
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["NodeA", "NodeB"]
    );
    assert_eq!(
        table.find_leaf("NodeA").unwrap().underlying.as_deref(),
        Some("Hop")
    );
    assert_eq!(
        table.find_leaf("Own").unwrap().underlying.as_deref(),
        Some("Hop")
    );
    // The group value overrides the member's own, including provider modifiers.
    for name in ["Own (via Relay)", "NodeA (via Relay)"] {
        assert_eq!(
            table.find_leaf(name).unwrap().underlying.as_deref(),
            Some("Relay")
        );
    }
    assert!(table.derived_leaf("nodea (VIA relay)").is_none());
    let origin = table.derived_leaf("NodeA (via Relay)").unwrap();
    assert_eq!(
        (origin.base.as_str(), origin.via.as_str()),
        ("NodeA", "Relay")
    );
    assert!(table.derived_leaf("NodeA").is_none());
}

#[test]
fn group_underlying_rejects_subnet_groups_and_name_collisions() {
    let load = |source: &str| {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyTable::from_profile(&profile).map(|_| ())
    };
    let error = load(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\nRelay = http, relay.example.test, 8080\n\
         [Proxy Group]\nNet = subnet, default=Leaf, underlying-proxy=Relay\n",
    )
    .unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("subnet policy group `Net` does not support underlying-proxy"),
        "{error:#}"
    );
    let error = load(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\nRelay = http, relay.example.test, 8080\n\
         Leaf (via Relay) = http, taken.example.test, 8080\n\
         [Proxy Group]\nG = select, Leaf, underlying-proxy=Relay\n",
    )
    .unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("derived policy `Leaf (via Relay)` conflicts with an existing policy"),
        "{error:#}"
    );
    let error = load(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\n\
         [Proxy Group]\nG = select, Leaf, underlying-proxy=Missing\n",
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("Missing"), "{error:#}");
}

#[tokio::test]
async fn smart_include_other_group_expands_members_after_policy_path_load() {
    let profile = parse_str(
        r#"
[Proxy Group]
Filtered = smart, include-other-group=Provider, policy-regex-filter=NodeA
Provider = select, policy-path=policy-path/nodes.list
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.find_group("Filtered").unwrap().members.is_empty());

    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixture_dir,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    assert_eq!(report.proxies_added, 2);
    assert_eq!(table.find_group("Filtered").unwrap().members, ["NodeA"]);
}

#[tokio::test]
async fn policy_paths_load_concurrently_before_ordered_injection() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let arrived = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    tokio::spawn({
        let arrived = arrived.clone();
        let notify = notify.clone();
        async move {
            for index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let arrived = arrived.clone();
                let notify = notify.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    assert!(socket.read(&mut request).await.unwrap() > 0);
                    arrived.fetch_add(1, Ordering::SeqCst);
                    notify.notify_waiters();
                    loop {
                        let notified = notify.notified();
                        if arrived.load(Ordering::SeqCst) == 2 {
                            break;
                        }
                        notified.await;
                    }
                    let body =
                        format!("Mock Node {index} = http, proxy-{index}.example.test, 8080\n");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        }
    });

    let profile = parse_str(
        &format!(
            "[Proxy Group]\nOne = select, policy-path=http://{address}/one.list\n\
                 Two = select, policy-path=http://{address}/two.list\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        cache_dir: std::env::temp_dir().join(format!(
            "spike-policy-path-parallel-{}",
            rand::random::<u64>()
        )),
        force_refresh: true,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let report = tokio::time::timeout(
        Duration::from_secs(3),
        table.load_policy_paths(&profile, opts),
    )
    .await
    .expect("parallel policy-path loading stalled")
    .unwrap();
    assert!(report.ok());
    assert_eq!(report.groups_loaded, 2);
    assert_eq!(report.proxies_added, 2);
    assert_eq!(arrived.load(Ordering::SeqCst), 2);
    assert!(table.find_leaf("Mock Node 0").is_some());
    assert!(table.find_leaf("Mock Node 1").is_some());
    assert!(table.find_leaf("mock node 0").is_none());
}

#[tokio::test]
async fn policy_path_progress_is_reported_before_the_batch_finishes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{Notify, mpsc};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let slow_started = Arc::new(Notify::new());
    let release_slow = Arc::new(Notify::new());
    tokio::spawn({
        let slow_started = Arc::clone(&slow_started);
        let release_slow = Arc::clone(&release_slow);
        async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let slow_started = Arc::clone(&slow_started);
                let release_slow = Arc::clone(&release_slow);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let length = socket.read(&mut request).await.unwrap();
                    let request = String::from_utf8_lossy(&request[..length]);
                    if request.contains("/slow.list") {
                        slow_started.notify_one();
                        release_slow.notified().await;
                    }
                    let body = "Mock = http, proxy.example.test, 8080\n";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        }
    });

    let fast_url = format!("http://{address}/fast.list");
    let slow_url = format!("http://{address}/slow.list");
    let profile = parse_str(
        &format!(
            "[Proxy Group]\nFast = select, policy-path={fast_url}\n\
             Slow = select, policy-path={slow_url}\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let cache_dir = std::env::temp_dir().join(format!(
        "spike-policy-path-progress-{}",
        rand::random::<u64>()
    ));
    let opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        cache_dir: cache_dir.clone(),
        force_refresh: true,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
    let load = tokio::spawn(async move {
        let progress = move |item| {
            progress_tx.send(item).unwrap();
        };
        let fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        table
            .load_policy_paths_with_policy(&profile, opts, &fetch_policy, Some(&progress))
            .await
    });

    tokio::time::timeout(Duration::from_secs(1), slow_started.notified())
        .await
        .expect("slow policy-path request did not start");
    let first = tokio::time::timeout(Duration::from_secs(1), progress_rx.recv())
        .await
        .expect("fast policy-path result waited for the slow source")
        .unwrap();
    assert_eq!(
        first.provider_id,
        crate::runtime::provider::refresh::provider_id("policy-group", "Fast", &fast_url)
    );
    assert_eq!(
        first.status,
        crate::runtime::ControlProviderRefreshItemStatus::Succeeded
    );

    release_slow.notify_one();
    let report = load.await.unwrap().unwrap();
    assert!(report.ok());
    assert_eq!(progress_rx.recv().await.unwrap().status, first.status);
    std::fs::remove_dir_all(cache_dir).unwrap();
}

#[tokio::test]
async fn yaml_providers_scope_duplicate_members_in_declaration_order() {
    let profile = parse_str(
        r#"proxy-providers:
  mock-z: {type: file, path: policy-path/nodes.list}
  mock-a: {type: file, path: policy-path/nodes.list}
proxy-groups:
  - {name: mock-group, type: select, use: [mock-z, mock-a, mock-z]}
rules: ["MATCH,mock-group"]
"#,
        &ParseOptions {
            yaml_config: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("testdata/fixtures/synthetic"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(report.ok());
    assert_eq!(
        table.find_group("mock-group").unwrap().members,
        ["NodeA", "NodeB", "mock-a/NodeA", "mock-a/NodeB"]
    );
}

#[tokio::test]
async fn policy_path_names_are_scoped_away_from_group_collisions() {
    let profile = parse_str(
        r#"
[Proxy Group]
NodeA = select, DIRECT
Provider = select, policy-path=policy-path/nodes.list
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");

    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixture_dir,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    assert!(table.find_leaf("Provider/NodeA").is_some());
    assert!(
        table
            .find_group("Provider")
            .unwrap()
            .members
            .iter()
            .any(|member| member == "Provider/NodeA")
    );
    assert_eq!(
        table.external_leaves(),
        [
            ("Provider/NodeA".to_owned(), "Provider".to_owned()),
            ("NodeB".to_owned(), "Provider".to_owned()),
        ]
    );
    table.validate_compiled_policy_names().unwrap();
}

#[tokio::test]
async fn policy_path_names_differing_only_in_case_from_groups_are_kept() {
    let profile = parse_str(
        "[Proxy Group]\nnodea = select, DIRECT\nProvider = select, policy-path=policy-path/nodes.list\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("testdata/fixtures/synthetic"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    assert!(table.find_leaf("NodeA").is_some());
    assert!(table.find_group("nodea").is_some());
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["NodeA", "NodeB"]
    );
    table.validate_compiled_policy_names().unwrap();
}

#[tokio::test]
async fn policy_path_skips_entries_that_restate_builtin_policies() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("sub.conf"),
        "[Proxy]\nDIRECT = direct\nREJECT = reject\nreject = reject\nNode = http, 192.0.2.1, 80\n",
    )
    .unwrap();
    let profile = parse_str(
        "[Proxy Group]\nProvider = select, policy-path=sub.conf\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    // Only exact built-in names are skipped; `reject` is an ordinary policy.
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["reject", "Node"]
    );
    assert_eq!(
        table.external_leaves(),
        [
            ("reject".to_owned(), "Provider".to_owned()),
            ("Node".to_owned(), "Provider".to_owned()),
        ]
    );
    assert!(table.find_leaf("Provider/DIRECT").is_none());
    assert!(table.find_leaf("Provider/REJECT").is_none());
    table.validate_compiled_policy_names().unwrap();
}

#[tokio::test]
async fn policy_path_loads_yaml_proxy_lists_and_skips_unconvertible_entries() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("sub.yaml"),
        r#"mixed-port: 7890
proxies:
  - {name: DIRECT, type: direct}
  - {name: Node A, type: http, server: 192.0.2.1, port: 8080, mptcp: true}
  - {name: Node B, type: trojan, server: proxy.example.test, port: 443, password: mock-pass, dialer-proxy: Node A}
  - {name: Node C, type: socks5, server: 192.0.2.3, port: 1080}
  - {name: Other, type: vless, server: 192.0.2.4, port: 443, uuid: 00000000-0000-4000-8000-000000000001, flow: xtls-rprx-vision}
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let profile = parse_str(
        "[Proxy Group]\nProvider = select, policy-path=sub.yaml, policy-regex-filter=^Node\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok(), "{:?}", report.errors);
    // `Node B` names its dialer, which a policy list cannot reference; the
    // filter drops `Other` before its conversion error counts.
    assert_eq!(report.skipped_lines, 1);
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["Node A", "Node C"]
    );
    assert!(table.find_leaf("Node A").is_some());
    table.validate_compiled_policy_names().unwrap();
}

#[test]
fn include_other_group_preserves_separately_declared_group_member() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
[Proxy Group]
Source = select, A
Target = select, Source, include-other-group=Source
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("Target").unwrap().members, ["Source", "A"]);
}

#[test]
fn group_category_is_preserved_as_display_metadata() {
    let profile = parse_str(
        "[Proxy Group]\nMedia = select, DIRECT, category=🎞 media\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(
        table.find_group("Media").unwrap().category.as_deref(),
        Some("🎞 media")
    );
}

#[test]
fn smart_group_ignores_internal_and_nested_members() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
[Proxy Group]
Child = select, A
Adaptive = smart, DIRECT, Child, REJECT, A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("Adaptive").unwrap().members, ["A"]);
}

#[test]
fn smart_group_still_rejects_unknown_members() {
    let profile = parse_str(
        "[Proxy]\nA = http, 127.0.0.1, 8080\n[Proxy Group]\nAdaptive = smart, A, Missing\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();
    assert_eq!(
        error.to_string(),
        "Smart group Adaptive references unknown proxy Missing"
    );
    let detail = crate::runtime::user_error::error_detail(&error).unwrap();
    assert_eq!(detail.code, "profile.smart_group_member_unknown");
    assert_eq!(detail.args["group"], "Adaptive");
    assert_eq!(detail.args["member"], "Missing");
}

#[test]
fn masque_parses_tcp_and_udp_transport_parameters() {
    let outbound = outbound_from_proxy_body(
            "masque, proxy.example.test, 443, username=mock-user, password=mock-pass, alpn=h3, port-hopping=5443;6443, port-hopping-interval=15",
        )
        .unwrap();
    match &outbound {
        Outbound::Masque {
            server,
            port,
            username,
            password,
            tls_config,
            port_hopping: Some(hopping),
            ..
        } => {
            assert_eq!(server, "proxy.example.test");
            assert_eq!(*port, 443);
            assert_eq!(username.as_deref(), Some("mock-user"));
            assert_eq!(password.as_deref(), Some("mock-pass"));
            assert_eq!(tls_config.alpn, &["h3"]);
            assert_eq!(hopping.ports(), &[5443, 6443]);
            assert_eq!(hopping.interval(), std::time::Duration::from_secs(15));
        }
        _ => panic!("expected MASQUE outbound"),
    }
    assert!(outbound.udp_capable());
}

#[test]
fn automatic_groups_reject_smart_children() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Adaptive = smart, A, B
Automatic = fallback, Adaptive
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();
    assert!(error.to_string().contains("automatic testing group"));
}

#[test]
fn quic_blocking_obeys_global_and_policy_modes() {
    use crate::runtime::outbound::BlockQuicMode;

    let mut direct = LeafPolicy::from(Outbound::Direct);
    let mut proxy = LeafPolicy::from(Outbound::Http {
        server: "proxy.example.test".into(),
        port: 8080,
        username: None,
        password: None,
        tls: false,
        tls_config: Default::default(),
        always_use_connect: false,
        headers: None,
    });

    let mut relay = LeafPolicy::from(Outbound::Socks5 {
        server: "relay.example.test".into(),
        port: 1080,
        username: None,
        password: None,
        tls: false,
        tls_config: Default::default(),
        udp_relay: true,
    });

    let per_policy = GlobalBlockQuicMode::PerPolicy;
    assert_eq!(direct.quic_action(per_policy), QuicAction::Allow);
    assert_eq!(proxy.quic_action(per_policy), QuicAction::Block);
    assert_eq!(relay.quic_action(per_policy), QuicAction::Adaptive);
    assert_eq!(
        proxy.quic_action(GlobalBlockQuicMode::AllProxy),
        QuicAction::Block
    );
    assert_eq!(
        direct.quic_action(GlobalBlockQuicMode::AllProxy),
        QuicAction::Allow
    );
    assert_eq!(
        direct.quic_action(GlobalBlockQuicMode::All),
        QuicAction::Block
    );
    assert_eq!(
        proxy.quic_action(GlobalBlockQuicMode::AlwaysAllow),
        QuicAction::Allow
    );

    assert_eq!(
        direct.transparent_udp_quic_action(GlobalBlockQuicMode::All, "QUIC"),
        QuicAction::Block
    );
    for protocol in ["UDP", "STUN"] {
        assert_eq!(
            direct.transparent_udp_quic_action(GlobalBlockQuicMode::All, protocol),
            QuicAction::Allow
        );
    }

    proxy.block_quic = BlockQuicMode::Off;
    assert_eq!(proxy.quic_action(per_policy), QuicAction::Allow);
    direct.block_quic = BlockQuicMode::On;
    assert_eq!(direct.quic_action(per_policy), QuicAction::Block);
    direct.block_quic = BlockQuicMode::Adaptive;
    assert_eq!(direct.quic_action(per_policy), QuicAction::Adaptive);
    relay.block_quic = BlockQuicMode::parse(" Adaptive ").unwrap();
    assert_eq!(relay.quic_action(per_policy), QuicAction::Adaptive);
}

#[test]
fn imported_share_links_build_runtime_outbounds() {
    let text = "ss://YWVzLTEyOC1nY206bW9jay1wYXNz@192.0.2.1:8388#SS\n\
        trojan://mock-pass@proxy.example.test:443?type=httpupgrade&path=%2Fup&sni=cover.example.test#Trojan\n\
        vmess://00000000-0000-4000-8000-000000000001@proxy.example.test:443?security=tls&type=httpupgrade#VMess\n\
        vless://00000000-0000-4000-8000-000000000001@[2001:db8::1]:80?type=ws&host=cover.example.test#VLESS\n";
    let imports = crate::runtime::import_share_links(text);
    assert_eq!(imports.len(), 4);
    for import in &imports {
        let proxy = import
            .proxy
            .as_ref()
            .unwrap_or_else(|| panic!("{import:?}"));
        outbound_from_proxy_body(&proxy.definition).unwrap();
    }
    match outbound_from_proxy_body(&imports[1].proxy.as_ref().unwrap().definition).unwrap() {
        Outbound::Trojan { ws, .. } => assert!(ws.http_upgrade),
        _ => panic!("expected trojan"),
    }
}

#[test]
fn imported_yaml_proxies_build_runtime_outbounds() {
    let text = r#"
proxies:
  - {name: SS, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: mock-pass, udp: true, plugin: obfs, plugin-opts: {mode: http, host: cover.example.test}}
  - {name: SS TLS, type: ss, server: 192.0.2.1, port: 443, cipher: 2022-blake3-aes-128-gcm, password: AAAAAAAAAAAAAAAAAAAAAA==, plugin: shadow-tls, plugin-opts: {host: cover.example.test, password: mock-secret, version: 3}}
  - name: VMess
    type: vmess
    server: proxy.example.test
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    alterId: 0
    cipher: auto
    tls: true
    servername: cover.example.test
    network: ws
    ws-opts: {path: /ws, headers: {Host: cover.example.test}, v2ray-http-upgrade: true}
    client-fingerprint: chrome
  - {name: VLESS, type: vless, server: proxy.example.test, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true, servername: cover.example.test, reality-opts: {public-key: CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk, short-id: "0102"}, client-fingerprint: chrome}
  - {name: Trojan, type: trojan, server: proxy.example.test, port: 443, password: mock-pass, sni: cover.example.test, skip-cert-verify: true, alpn: [h2, http/1.1]}
  - {name: Snell, type: snell, server: 192.0.2.2, port: 8000, psk: mock-secret, version: 4, udp: true, obfs-opts: {mode: http, host: cover.example.test}}
  - {name: HTTP, type: http, server: 192.0.2.3, port: 443, tls: true, username: mock-user, password: mock-pass, headers: {X-Mock: one}}
  - {name: SOCKS, type: socks5, server: 192.0.2.3, port: 1080, username: mock-user, password: mock-pass, udp: true, dialer-proxy: HTTP}
  - {name: Hysteria, type: hysteria2, server: proxy.example.test, ports: "443,8000-9000", hop-interval: 30, password: mock-pass, up: 30 Mbps, down: 200, obfs: salamander, obfs-password: mock-secret}
  - {name: TUIC, type: tuic, server: proxy.example.test, ip: 203.0.113.9, port: 443, uuid: 00000000-0000-4000-8000-000000000001, password: mock-pass, alpn: [h3]}
  - {name: AnyTLS, type: anytls, server: proxy.example.test, port: 443, password: mock-pass, client-fingerprint: safari, ip-version: ipv4-prefer, tfo: true}
  - {name: SSH, type: ssh, server: 192.0.2.4, port: 22, username: mock-user, password: mock-pass}
"#;
    let imports = crate::runtime::import_share_links(text);
    assert_eq!(imports.len(), 12);
    for import in &imports {
        let proxy = import
            .proxy
            .as_ref()
            .unwrap_or_else(|| panic!("{import:?}"));
        outbound_from_proxy_body(&proxy.definition).unwrap();
    }
    assert_eq!(imports[1].line, 4);
    match outbound_from_proxy_body(&imports[2].proxy.as_ref().unwrap().definition).unwrap() {
        Outbound::Vmess { ws, .. } => assert!(ws.http_upgrade),
        _ => panic!("expected vmess"),
    }
}

#[test]
fn dns_to_the_own_wireguard_address_is_answered_locally() {
    let profile = parse_str(
        "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel\n\
         [WireGuard mock-tunnel]\n\
         private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
         self-ip=192.0.2.2\nself-ip-v6=2001:db8::2\n\
         peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=\"192.0.2.0/24, 2001:db8::/64\", endpoint=127.0.0.1:19051)\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.is_tunnel_self_dns("192.0.2.2:53".parse().unwrap()));
    assert!(table.is_tunnel_self_dns("[2001:db8::2]:53".parse().unwrap()));
    // Other ports and other tunnel addresses keep their normal routing.
    assert!(!table.is_tunnel_self_dns("192.0.2.2:853".parse().unwrap()));
    assert!(!table.is_tunnel_self_dns("192.0.2.3:53".parse().unwrap()));
    assert!(!table.is_tunnel_self_dns("100.64.0.2:53".parse().unwrap()));
}
