use super::*;

#[test]
fn script_records_bound_text_on_character_boundaries() {
    let dir = std::env::temp_dir().join(format!("spike-script-records-{}", next_request_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let events = RuntimeEventLog::new(64);
    let long = format!("a{}", "界".repeat(MAX_RECORD_TEXT));
    let payload = serde_json::json!({
        "op": "notify", "title": long, "subtitle": long, "body": long
    });
    let host = HostBindings {
        store: ScriptStore::open(&dir).unwrap(),
        default_key: "mock".into(),
        script_name: "Mock".into(),
        events: Some(Arc::clone(&events)),
        router: None,
        engine: None,
        geoip: None,
        rewrite_enabled: Arc::new(AtomicBool::new(false)),
        capture_enabled: Arc::new(AtomicBool::new(false)),
        editor: false,
    };
    let result = dispatch_host_cmd(&payload.to_string(), &host);
    assert_eq!(result, "null");
    let records = events.script_records(None, 10, false);
    for field in ["content", "subtitle", "body"] {
        let text = records.events[0].data[field].as_str().unwrap();
        assert!(text.len() <= MAX_RECORD_TEXT + '…'.len_utf8());
        assert!(text.ends_with('…'));
    }
    assert_eq!(bounded_record_text("short"), "short");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn http_client_binary_bodies_are_sent_as_bytes() {
    let job = serde_json::json!({
        "method": "POST",
        "opts": {
            "url": "https://upload.example.test/",
            "body": { "__spike_binary_base64": "AAEC/w==" }
        }
    });
    let request = parse_http_job(&job, Duration::from_secs(5)).unwrap();
    assert_eq!(request.body.as_deref(), Some([0, 1, 2, 255].as_slice()));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn runtime_script_invocation_pins_dependencies_across_admission_wait() {
    let harness = EditorHarness::new().await;
    let scripts = Arc::clone(&harness.source_scripts);
    scripts.attach(
        Arc::clone(&harness.source_router),
        Arc::clone(&harness.source),
        Arc::clone(&harness.source_dns),
        GeoDb::empty(),
        Arc::clone(&harness.source_events),
        None,
    );
    let router = Arc::downgrade(&harness.source_router);
    let dns = Arc::downgrade(&harness.source_dns);
    let held = Arc::clone(&scripts.permits)
        .acquire_many_owned(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let invocation = scripts.evaluate_text("$done({pinned: true});", "", None);
    tokio::pin!(invocation);
    tokio::select! {
        biased;
        result = &mut invocation => panic!("Invocation bypassed admission: {result:?}"),
        _ = std::future::ready(()) => {}
    }
    drop(harness);
    assert!(router.upgrade().is_some());
    assert!(dns.upgrade().is_some());
    drop(held);
    let output = invocation.await.unwrap();
    assert_eq!(output.value["pinned"], true);
    assert!(router.upgrade().is_none());
    assert!(dns.upgrade().is_none());
    let error = scripts
        .evaluate_text("$done({});", "", None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Script router is retired"));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn nested_rule_script_runs_inline_without_another_permit() {
    let mut rule = ScriptDefinition::temporary(
        "$done({matched: $request.hostname === 'hit.example.test'});".into(),
        ScriptKind::Rule,
        Duration::from_secs(5),
    )
    .unwrap();
    rule.name = "check".into();
    let harness = EditorHarness::with_scripts(vec![rule]).await;
    let scripts = Arc::clone(&harness.source_scripts);
    scripts.attach(
        Arc::clone(&harness.source_router),
        Arc::clone(&harness.source),
        Arc::clone(&harness.source_dns),
        GeoDb::empty(),
        Arc::clone(&harness.source_events),
        None,
    );
    // Every session is busy, as when each one routes its own request.
    let held = Arc::clone(&scripts.permits)
        .acquire_many_owned(MAX_CONCURRENT as u32)
        .await
        .unwrap();
    let meta = RequestMeta {
        host: "hit.example.test".into(),
        port: 443,
        ..Default::default()
    };
    let nested = Arc::clone(&scripts);
    let (matched, elapsed, too_deep) = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let _outer = SessionScope::enter(Instant::now() + Duration::from_secs(5));
        let matched = nested.evaluate_rule_blocking("check", &meta);
        let elapsed = started.elapsed();
        let _deeper: Vec<_> = (1..MAX_NESTED_SESSIONS)
            .map(|_| SessionScope::enter(Instant::now() + Duration::from_secs(5)))
            .collect();
        (
            matched,
            elapsed,
            nested.evaluate_rule_blocking("check", &meta),
        )
    })
    .await
    .unwrap();
    drop(held);
    assert_eq!(matched, Some(true));
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    assert_eq!(too_deep, Some(false));
    assert_eq!(ACTIVE_SESSION.get(), None);
}

#[cfg(unix)]
struct EditorHarness {
    source: Arc<PolicyEngine>,
    source_scripts: Arc<ScriptRuntime>,
    source_events: Arc<RuntimeEventLog>,
    source_router: Arc<Router>,
    source_dns: Arc<DnsResolver>,
    source_fake_store: Option<Arc<crate::runtime::state::FakeIpStore>>,
    engine: Arc<PolicyEngine>,
    router: Arc<Router>,
    dns: Arc<DnsResolver>,
    scripts: Arc<ScriptRuntime>,
    owner: crate::runtime::ProxyEditorStorage,
    fixture: crate::runtime::editor_storage::tests::Fixture,
}

#[cfg(unix)]
impl EditorHarness {
    async fn new() -> Self {
        Self::with_scripts(Vec::new()).await
    }

    async fn with_scripts(definitions: Vec<ScriptDefinition>) -> Self {
        Self::with_context(
            definitions,
            crate::runtime::dns::DnsConfig {
                use_system_resolvers: false,
                read_etc_hosts: false,
                servers: Vec::new(),
                ..Default::default()
            },
            false,
        )
        .await
    }

    async fn with_context(
        definitions: Vec<ScriptDefinition>,
        dns_config: crate::runtime::dns::DnsConfig,
        persistent_fake_ip: bool,
    ) -> Self {
        Self::with_probe_context(
            definitions,
            dns_config,
            persistent_fake_ip,
            "http://127.0.0.1:9/",
            "direct",
        )
        .await
    }

    async fn with_probe_context(
        definitions: Vec<ScriptDefinition>,
        dns_config: crate::runtime::dns::DnsConfig,
        persistent_fake_ip: bool,
        test_url: &str,
        draft: &str,
    ) -> Self {
        use crate::runtime::policy::PolicyTable;
        use crate::runtime::stats::RuntimeMetrics;
        let fixture = crate::runtime::editor_storage::tests::Fixture::new();
        let profile = crate::profile::parse_str(
            &format!("[General]\nproxy-test-url = {test_url}\n[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nPick = select,A,B\n[Rule]\nFINAL,Pick\n"),
            &Default::default(),
        ).unwrap();
        let source = PolicyEngine::with_runtime_context(
            PolicyTable::from_profile(&profile).unwrap(),
            crate::runtime::outbound::DialOptions::default(),
            RuntimeMetrics::new(),
            fixture.active.clone(),
        );
        source.select_member("Pick", "A").await.unwrap();
        let store = ScriptStore::open(&fixture.active.state_dir).unwrap();
        store.write("decision", Some("mock-active")).unwrap();
        let source_scripts = Arc::new(ScriptRuntime::new(definitions, store, 1));
        let source_events = RuntimeEventLog::new(64);
        source_scripts.deps.lock().unwrap().events = Some(Arc::clone(&source_events));
        let source_router = Arc::new(Router::from_profile(&profile, fixture.parent.clone()));
        source_router.attach_scripts(
            Arc::clone(&source_scripts) as Arc<dyn crate::runtime::router::RuleScriptEvaluator>
        );
        let source_fake_store = if persistent_fake_ip {
            Some(
                crate::runtime::state::FakeIpStore::open(
                    &fixture.parent.join("mock-profile.conf"),
                    &fixture.active.state_dir,
                )
                .await,
            )
        } else {
            None
        };
        let source_dns = if let Some(store) = &source_fake_store {
            crate::runtime::snapshot::new_persistent_dns_with_outbound(
                dns_config,
                Arc::clone(&source_router),
                Arc::clone(&source),
                GeoDb::empty(),
                Arc::clone(store),
                None,
            )
            .await
        } else {
            crate::runtime::snapshot::new_dns_with_outbound(
                dns_config,
                Arc::clone(&source_router),
                Arc::clone(&source),
                GeoDb::empty(),
            )
        };
        let owner =
            crate::runtime::ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let (engine, _) = source
            .fork_proxy_editor_draft_with_storage(
                &crate::profile::parse_proxy_definition(draft).unwrap(),
                &profile,
                owner.lease().unwrap(),
            )
            .await
            .unwrap();
        let (router, dns) = crate::runtime::snapshot::fork_proxy_editor_dns_context(
            &source_dns,
            Arc::clone(&engine),
        )
        .unwrap();
        let scripts = router
            .current_script_runtime()
            .unwrap()
            .as_any_arc()
            .downcast::<ScriptRuntime>()
            .unwrap();
        Self {
            source,
            source_scripts,
            source_events,
            source_router,
            source_dns,
            source_fake_store,
            engine,
            router,
            dns,
            scripts,
            owner,
            fixture,
        }
    }

    async fn evaluate(&self, code: String) -> Result<ScriptOutput> {
        let definition =
            ScriptDefinition::temporary(code, ScriptKind::Generic, Duration::from_secs(2))?;
        self.dns
            .scope_proxy_editor_connectors(
                self.scripts.evaluate(&definition, ScriptInput::default()),
            )
            .await?
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_http_api_geoip_uses_only_private_databases() {
    let harness = EditorHarness::new().await;
    let database = GeoDb::open(
        &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/fixtures/GeoLite2-Country-Test.mmdb"),
    )
    .unwrap();
    assert_eq!(
        database
            .country_code("2.125.160.216".parse().unwrap())
            .as_deref(),
        Some("GB")
    );
    harness.source_scripts.deps.lock().unwrap().geoip = Some(Arc::clone(&database));
    let code = "$httpAPI('GET','/v1/geoip?ip=2.125.160.216',{},function(v){$done({lookup:v,utils:$utils.geoip('2.125.160.216')});});";
    let empty = harness.evaluate(code.into()).await.unwrap().value;
    assert!(empty["lookup"]["country"].is_null());
    assert!(empty["lookup"]["geoip-db-date"].is_null());
    assert!(empty["utils"].is_null());
    harness.scripts.deps.lock().unwrap().geoip = Some(database);
    let loaded = harness.evaluate(code.into()).await.unwrap().value;
    assert_eq!(loaded["lookup"]["country"], "GB");
    assert!(loaded["lookup"]["geoip-db-date"].as_u64().is_some());
    assert_eq!(loaded["utils"], "GB");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_dependencies_isolate_mutations_and_release_the_session_graph() {
    let mut harness = EditorHarness::new().await;
    let store_path = harness.fixture.active.state_dir.join("script-store.json");
    let original_disk = std::fs::read(&store_path).unwrap();
    let output = harness
        .evaluate(
            "var selected = $surge.setSelectGroupPolicy('Pick', 'B');\n\
         var mode = $surge.setOutboundMode('direct');\n\
         $persistentStore.write('mock-private', 'decision');\n\
         console.log('mock-private-log');\n\
         $notification.post('mock-private-notification', '', 'mock-body');\n\
         $done({selected:selected, mode:mode});"
                .into(),
        )
        .await
        .unwrap();
    assert_eq!(output.value["selected"], true);
    assert_eq!(output.value["mode"], true);
    assert_eq!(
        harness.engine.current_selection("Pick").await.as_deref(),
        Some("B")
    );
    assert_eq!(
        harness.source.current_selection("Pick").await.as_deref(),
        Some("A")
    );
    assert_eq!(harness.router.outbound_mode().0, OutboundMode::Direct);
    assert_eq!(harness.source_router.outbound_mode().0, OutboundMode::Rule);
    assert_eq!(
        harness.scripts.store.read("decision").as_deref(),
        Some("mock-private")
    );
    assert_eq!(
        harness.source_scripts.store.read("decision").as_deref(),
        Some("mock-active")
    );
    assert_eq!(std::fs::read(&store_path).unwrap(), original_disk);
    assert_eq!(harness.source_events.metrics().0, 0);
    let deps = harness.scripts.deps().unwrap();
    assert_eq!(deps.events.as_ref().unwrap().metrics().0, 2);
    assert!(!Arc::ptr_eq(
        deps.events.as_ref().unwrap(),
        &harness.source_events
    ));
    assert!(Arc::ptr_eq(deps.engine.as_ref().unwrap(), &harness.engine));
    assert!(Arc::ptr_eq(deps.router.as_ref().unwrap(), &harness.router));
    assert!(Arc::ptr_eq(deps.dns.as_ref().unwrap(), &harness.dns));
    assert!(deps.control_plane.is_none());
    drop(deps);
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
    harness
        .dns
        .retire_proxy_editor_children(Duration::from_secs(1))
        .await
        .unwrap();
    let engine = Arc::downgrade(&harness.engine);
    let router = Arc::downgrade(&harness.router);
    let dns = Arc::downgrade(&harness.dns);
    drop(harness.engine);
    drop(harness.dns);
    drop(harness.router);
    assert!(engine.upgrade().is_none());
    assert!(router.upgrade().is_none());
    assert!(dns.upgrade().is_none());
    let late = ScriptDefinition::temporary(
        "$persistentStore.write('mock-late', 'decision'); $done({});".into(),
        ScriptKind::Generic,
        Duration::from_secs(1),
    )
    .unwrap();
    let error = harness
        .scripts
        .evaluate(&late, ScriptInput::default())
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("retired"));
    assert_eq!(
        harness.scripts.store.read("decision").as_deref(),
        Some("mock-private")
    );
    // A retained script object cannot keep the filesystem lease alive.
    harness.owner.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_http_uses_private_policy_choices_and_owned_connectors() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let harness = EditorHarness::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url =
        serde_json::to_string(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let code = format!(
        "$httpClient.get({url}, function(e,r,d) {{$done({{error:e||null,status:r.status,trailers:r&&r.trailers,data:d}});}});"
    );
    harness.engine.select_member("Pick", "B").await.unwrap();
    let rejected = harness.evaluate(code.clone()).await.unwrap();
    assert!(!rejected.value["error"].is_null());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );
    harness.engine.select_member("Pick", "A").await.unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|part| part == b"\r\n\r\n") {
            let mut buffer = [0; 1024];
            let size = stream.read(&mut buffer).await.unwrap();
            assert!(size > 0 && request.len() + size <= 16384);
            request.extend_from_slice(&buffer[..size]);
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                  9\r\nmock-body\r\n0\r\ngrpc-status: 0\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let response = harness.evaluate(code).await.unwrap();
    assert!(response.value["error"].is_null());
    assert_eq!(response.value["status"], 200);
    assert_eq!(response.value["data"], "mock-body");
    assert_eq!(response.value["trailers"]["grpc-status"], "0");
    assert_eq!(
        harness.source.current_selection("Pick").await.as_deref(),
        Some("A")
    );
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_probes_use_the_draft_endpoint_and_private_group_state() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/probe");
    let draft = format!(
        "http,127.0.0.1,{},username=mock-user,password=mock-pass",
        address.port()
    );
    let harness = EditorHarness::with_probe_context(
        Vec::new(),
        crate::runtime::dns::DnsConfig {
            use_system_resolvers: false,
            read_etc_hosts: false,
            ..Default::default()
        },
        false,
        &url,
        &draft,
    )
    .await;
    let draft_name = harness
        .engine
        .table()
        .leaves
        .keys()
        .find(|name| !harness.source.table().leaves.contains_key(*name))
        .unwrap()
        .clone();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let byte = socket.read_u8().await.unwrap();
                request.push(byte);
                assert!(request.len() <= 8192);
            }
            requests.push(String::from_utf8(request).unwrap());
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
        requests
    });
    let output = harness.evaluate(format!(r#"
        $httpAPI('POST','/v1/policies/test',{{policy_names:['{draft_name}','B']}},function(policies) {{
          $httpAPI('POST','/policy_groups/test',{{group_name:'Pick'}},function(group) {{
            $httpAPI('GET','/policy_groups/test_results',{{}},function(results) {{
              $done({{policies:policies,group:group,results:results}});
            }});
          }});
        }});"#)).await.unwrap();
    assert_eq!(output.value["policies"]["ok"], false);
    assert_eq!(output.value["policies"]["results"][0]["policy"], draft_name);
    assert_eq!(output.value["policies"]["results"][0]["ok"], true);
    assert_eq!(output.value["policies"]["results"][1]["ok"], false);
    assert_eq!(output.value["group"]["available"], serde_json::json!(["A"]));
    let results = output.value["group"]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(
        results
            .iter()
            .any(|r| r["member"] == "A" && r["ok"] == true && r["tested_at_unix_ms"].is_number())
    );
    assert_eq!(output.value["results"]["results"]["Pick"]["A"]["ok"], true);
    assert_eq!(output.value["results"]["results"]["Pick"]["B"]["ok"], false);
    assert!(
        harness
            .source
            .group_probe_snapshots(harness.source.table().find_group("Pick").unwrap())
            .await
            .is_empty()
    );
    assert_eq!(
        harness.source.current_selection("Pick").await.as_deref(),
        Some("A")
    );
    assert_eq!(harness.source_events.metrics().0, 0);
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        1
    );
    let requests = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    let auth = requests[0]
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        .unwrap()
        .1
        .trim();
    assert_eq!(auth, "Basic bW9jay11c2VyOm1vY2stcGFzcw==");
    assert!(
        !requests[1]
            .to_ascii_lowercase()
            .contains("proxy-authorization")
    );
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(2))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_probe_deadline_releases_the_stalled_connection() {
    use tokio::io::AsyncReadExt;
    let harness = EditorHarness::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (accepted, receiving) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await.unwrap());
            assert!(request.len() <= 8192);
        }
        accepted.send(()).unwrap();
        let mut byte = [0];
        socket.read(&mut byte).await.unwrap()
    });
    let definition = ScriptDefinition::temporary(format!(
        "$httpAPI('POST','/policies/test',{{policy_names:['A'],url:'http://{address}/probe'}},function(v){{$done(v);}});"
    ), ScriptKind::Generic, Duration::from_millis(500)).unwrap();
    let scripts = Arc::clone(&harness.scripts);
    let dns = Arc::clone(&harness.dns);
    let evaluation = tokio::spawn(async move {
        dns.scope_proxy_editor_connectors(scripts.evaluate(&definition, ScriptInput::default()))
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), receiving)
        .await
        .unwrap()
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), evaluation)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("timed out"));
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(harness.source_events.metrics().0, 0);
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        0
    );
    assert!(
        harness
            .source
            .group_probe_snapshots(harness.source.table().find_group("Pick").unwrap())
            .await
            .is_empty()
    );
    assert!(
        harness
            .engine
            .group_probe_snapshots(harness.engine.table().find_group("Pick").unwrap())
            .await
            .is_empty()
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_probe_parameter_errors_do_not_mutate_state() {
    let harness = EditorHarness::new().await;
    let output = harness.evaluate(r#"
        $httpAPI('POST','/policies/test',{},function(missing) {
          $httpAPI('POST','/policies/test',{policy_names:['not-present']},function(unknown) {
            $httpAPI('POST','/policies/test',{policy_names:['B','b']},function(duplicate) {
              $httpAPI('POST','/policies/test',{policy_names:['B'],url:'invalid'},function(url) {
                $httpAPI('POST','/policy_groups/test',{},function(group) {
                  $httpAPI('POST','/policy_groups/test',{group_name:'not-present'},function(unknownGroup) {
                    $done([missing,unknown,duplicate,url,group,unknownGroup]);
                  });
                });
              });
            });
          });
        });"#.into()).await.unwrap();
    for value in output.value.as_array().unwrap() {
        assert_eq!(value["ok"], false);
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty())
        );
    }
    for engine in [&harness.source, &harness.engine] {
        assert!(
            engine
                .group_probe_snapshots(engine.table().find_group("Pick").unwrap())
                .await
                .is_empty()
        );
        assert_eq!(engine.current_selection("Pick").await.as_deref(), Some("A"));
    }
    assert_eq!(harness.source_events.metrics().0, 0);
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        0
    );
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(2))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_policy_views_use_the_private_table_and_test_results() {
    let harness = EditorHarness::new().await;
    let draft_name = harness
        .engine
        .table()
        .leaves
        .keys()
        .find(|name| !harness.source.table().leaves.contains_key(*name))
        .unwrap()
        .clone();
    let output = harness.evaluate(format!(r#"
        $httpAPI('GET', '/v1/policies', {{}}, function(list) {{
          $httpAPI('GET', '/policies/detail?policy_name={draft_name}', {{}}, function(detail) {{
            $httpAPI('GET', '/policies/detail', {{}}, function(missing) {{
              $httpAPI('GET', '/policies/detail', {{policy_name:'not-present'}}, function(unknown) {{
                $done({{list:list,detail:detail,missing:missing,unknown:unknown}});
              }});
            }});
          }});
        }});"#)).await.unwrap();
    let mut names = harness
        .engine
        .table()
        .leaves
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    names.sort_by(|left, right| {
        left.to_ascii_lowercase()
            .cmp(&right.to_ascii_lowercase())
            .then_with(|| left.cmp(right))
    });
    assert_eq!(output.value["list"]["policies"], serde_json::json!(names));
    let details = output.value["list"]["details"].as_array().unwrap();
    assert_eq!(details.len(), names.len());
    for detail in details {
        let leaf = &harness.engine.table().leaves[detail["name"].as_str().unwrap()];
        assert_eq!(detail["type"], leaf.outbound.kind());
        assert_eq!(detail["udp"], leaf.outbound.udp_capable());
    }
    assert_eq!(output.value["detail"]["policy"]["name"], draft_name);
    assert_eq!(output.value["detail"]["policy"]["type"], "direct");
    assert_eq!(output.value["missing"]["ok"], false);
    assert_eq!(output.value["unknown"]["ok"], false);

    // REJECT proves recording and projection without accessing an external endpoint.
    let active = harness
        .source
        .test_group("Pick", Some("B"), Some(Arc::clone(&harness.source_dns)))
        .await
        .unwrap();
    assert!(!active[0].ok);
    let empty = harness
        .evaluate("$httpAPI('GET','/policy_groups/test_results',{},function(v){$done(v);});".into())
        .await
        .unwrap();
    assert_eq!(empty.value["results"]["Pick"], serde_json::json!({}));
    harness
        .dns
        .scope_proxy_editor_connectors(harness.engine.test_group(
            "Pick",
            Some("B"),
            Some(Arc::clone(&harness.dns)),
        ))
        .await
        .unwrap()
        .unwrap();
    let active_group = harness.source.table().find_group("Pick").unwrap();
    let active_before = harness.source.group_probe_snapshots(active_group).await;
    let output = harness
        .evaluate(
            "$httpAPI('GET','/v1/policy_groups/test_results',{},function(v){$done(v);});".into(),
        )
        .await
        .unwrap();
    assert_eq!(output.value["results"]["Pick"]["B"]["ok"], false);
    let private = harness
        .engine
        .group_probe_snapshots(harness.engine.table().find_group("Pick").unwrap())
        .await;
    assert_eq!(
        output.value["results"]["Pick"]["B"]["updated_at"],
        private["B"].checked_at_unix_ms
    );
    assert!(
        output.value["results"]["Pick"]["B"]["updated_at"]
            .as_u64()
            .is_some()
    );
    let active_after = harness.source.group_probe_snapshots(active_group).await;
    assert_eq!(active_before.len(), active_after.len());
    for (name, before) in active_before {
        let after = &active_after[&name];
        assert_eq!(
            (before.ok, before.latency_ms, before.checked_at_unix_ms),
            (after.ok, after.latency_ms, after.checked_at_unix_ms)
        );
    }
    assert_eq!(harness.source_events.metrics().0, 0);
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(2))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_dns_api_flushes_only_private_cache_and_mappings() {
    use crate::runtime::dns::DnsConfig;
    use crate::runtime::general::HostList;
    use std::net::{IpAddr, Ipv4Addr};
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = DnsConfig {
        servers: vec![upstream.local_addr().unwrap()],
        use_system_resolvers: false,
        read_etc_hosts: false,
        fake_ip_enabled: true,
        always_real_ip: HostList::parse("real.example.test"),
        ..Default::default()
    };
    config.static_hosts.insert(
        "real.example.test".into(),
        vec!["192.0.2.10".parse().unwrap()],
    );
    let harness = EditorHarness::with_context(Vec::new(), config, true).await;
    let server = tokio::spawn(async move {
        let mut buffer = [0; 512];
        for last in [1, 2, 3] {
            let (length, peer) =
                tokio::time::timeout(Duration::from_secs(3), upstream.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            if last == 3 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            upstream
                .send_to(
                    &crate::runtime::dns::a_response_with_ttl(
                        &buffer[..length],
                        Ipv4Addr::new(192, 0, 2, last),
                        300,
                    ),
                    peer,
                )
                .await
                .unwrap();
        }
    });
    for (dns, last) in [(&harness.source_dns, 1), (&harness.dns, 2)] {
        let resolved =
            tokio::time::timeout(Duration::from_secs(3), dns.resolve("cached.example.test"))
                .await
                .unwrap();
        assert_eq!(resolved, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))]);
        let query = crate::runtime::dns::build_query("real.example.test", 1).unwrap();
        assert!(
            crate::runtime::dns::answer_query_for_client(
                dns,
                &query,
                None,
                Some("127.0.0.1:0".parse().unwrap())
            )
            .await
            .unwrap()
            .is_some()
        );
    }
    let active_fake = harness
        .source_dns
        .resolve_for_client("active-fake.example.test", 1)
        .await;
    let private_fake = harness
        .dns
        .resolve_for_client("private-fake.example.test", 1)
        .await;
    assert_eq!(active_fake.len(), 1);
    assert_eq!(private_fake.len(), 1);
    let store = harness.source_fake_store.as_ref().unwrap();
    store.flush().await.unwrap();
    let persisted = store.snapshot().await;
    let disk = std::fs::read(store.path()).unwrap();
    let active_before = harness.source_dns.metrics().await;
    let private_before = harness.dns.metrics().await;
    assert!(private_before.cache_entries > 0);
    assert!(private_before.fake_ip_entries > 0);
    assert!(private_before.real_ip_mappings > 0);
    let output = harness
        .evaluate(
            r#"
        $httpAPI('GET', '/v1/dns', {}, function(before) {
          $httpAPI('POST', '/dns/flush', {}, function(flushed) {
            $httpAPI('GET', '/dns', {}, function(after) {
              $httpAPI('POST', '/v1/test/dns_delay', {}, function(delay) {
                $done({before:before,flushed:flushed,after:after,delay:delay});
              });
            });
          });
        });"#
                .into(),
        )
        .await
        .unwrap();
    let cache = output.value["before"]["dnsCache"].as_array().unwrap();
    let entry = cache
        .iter()
        .find(|entry| entry["domain"] == "cached.example.test")
        .unwrap();
    assert_eq!(entry["address"], serde_json::json!(["192.0.2.2"]));
    assert!(entry["expires"].as_u64().is_some());
    assert_eq!(output.value["flushed"]["ok"], true);
    assert_eq!(
        output.value["flushed"]["cache_entries_removed"],
        private_before.cache_entries
    );
    assert_eq!(
        output.value["flushed"]["fake_ip_entries_removed"],
        private_before.fake_ip_entries
    );
    assert_eq!(
        output.value["flushed"]["real_ip_mappings_removed"],
        private_before.real_ip_mappings
    );
    assert!(output.value["flushed"].get("revision").is_none());
    assert!(
        output.value["after"]["dnsCache"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        output.value["after"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["kind"] == "local" && record["domain"] == "real.example.test")
    );
    assert!(
        output.value["delay"]["delay"]
            .as_u64()
            .is_some_and(|delay| delay >= 1)
    );
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    let active_after = harness.source_dns.metrics().await;
    assert_eq!(active_after.cache_entries, active_before.cache_entries);
    assert_eq!(active_after.fake_ip_entries, active_before.fake_ip_entries);
    assert_eq!(
        active_after.real_ip_mappings,
        active_before.real_ip_mappings
    );
    assert_eq!(
        harness.source_dns.resolve("cached.example.test").await,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        harness
            .source_dns
            .fake_ip_domain(active_fake[0])
            .await
            .as_deref(),
        Some("active-fake.example.test")
    );
    assert_eq!(store.snapshot().await, persisted);
    assert_eq!(std::fs::read(store.path()).unwrap(), disk);
    assert_eq!(harness.source_events.metrics().0, 0);
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        1
    );
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(2))
        .await
        .unwrap();
    store.prepare_retirement().await.commit();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_dns_api_reports_unavailable_private_upstreams() {
    let harness = EditorHarness::new().await;
    let output = harness
        .evaluate(
            r#"
        $httpAPI('POST', '/test/dns_delay', {}, function(delay) {
          $httpAPI('GET', '/dns', {}, function(dns) {$done({delay:delay,dns:dns});});
        });"#
                .into(),
        )
        .await
        .unwrap();
    assert_eq!(output.value["delay"]["ok"], false);
    assert!(
        output.value["delay"]["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );
    assert!(
        output.value["dns"]["dnsCache"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        output.value["dns"]["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(harness.source_dns.metrics().await.cache_entries, 0);
    assert_eq!(harness.source_events.metrics().0, 0);
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_control_api_revalidates_storage_without_an_outer_scope() {
    let harness = EditorHarness::new().await;
    let cache = harness.engine.runtime_directories().cache_dir.clone();
    let held = cache.with_file_name("held-cache");
    std::fs::rename(&cache, &held).unwrap();
    crate::runtime::directories::ensure_private_directory(&cache).unwrap();
    let definition = ScriptDefinition::temporary(
        "$httpAPI('POST','/outbound',{mode:'direct'},function(v){$done(v);});".into(),
        ScriptKind::Generic,
        Duration::from_secs(2),
    )
    .unwrap();
    let result = harness
        .scripts
        .evaluate(&definition, ScriptInput::default())
        .await;
    std::fs::remove_dir(&cache).unwrap();
    std::fs::rename(&held, &cache).unwrap();
    assert!(
        format!("{:#}", result.unwrap_err()).contains("Editor storage directory identity changed")
    );
    assert_eq!(harness.router.outbound_mode(), (OutboundMode::Rule, None));
    assert_eq!(
        harness.source_router.outbound_mode(),
        (OutboundMode::Rule, None)
    );
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        0
    );
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_control_api_uses_private_routing_and_feature_state() {
    let definition = ScriptDefinition::temporary(
        "$done({});".into(),
        ScriptKind::Generic,
        Duration::from_secs(1),
    )
    .unwrap();
    let harness = EditorHarness::with_scripts(vec![definition]).await;
    let disk = std::fs::read(harness.fixture.active.state_dir.join("script-store.json")).unwrap();
    let output = harness.evaluate(
        r#"var result = {};
        $httpAPI(' post ', '/v1/policy_groups/select', {group_name:'Pick',policy:'B'}, function(v){result.selection=v;});
        $httpAPI('GET', '/policy_groups/select?group_name=%50ick', {}, function(v){result.selected=v;});
        $httpAPI('GET', '/policy_groups', {}, function(v){result.groups=v;});
        $httpAPI('POST', '/v1/outbound/global', {policy:' Pick '}, function(v){result.global=v;});
        $httpAPI('GET', '/outbound', {}, function(v){result.outbound=v;});
        $httpAPI('GET', '/v1/outbound/global', {}, function(v){result.remembered=v;});
        $httpAPI('POST', '/features/scripting', {enabled:true}, function(v){result.scriptingEnabled=v;});
        $httpAPI('POST', '/features/scripting', {enabled:false}, function(v){result.scripting=v;});
        $httpAPI('GET', '/features/scripting', {}, function(v){result.scriptingRead=v;$done(result);});"#.into()
    ).await.unwrap();
    assert_eq!(output.value["selection"]["policy"], "B");
    assert_eq!(output.value["selected"]["policy"], "B");
    assert_eq!(output.value["groups"]["policy_groups"][0]["policy"], "B");
    assert_eq!(output.value["global"]["policy"], "Pick");
    assert_eq!(output.value["remembered"]["policy"], "Pick");
    assert_eq!(output.value["outbound"]["mode"], "proxy");
    assert_eq!(output.value["scripting"]["enabled"], false);
    assert_eq!(output.value["scriptingEnabled"]["enabled"], true);
    assert_eq!(output.value["scriptingRead"]["enabled"], false);
    assert_eq!(
        harness.router.outbound_mode(),
        (OutboundMode::Global, Some("Pick".into()))
    );
    assert_eq!(
        harness.source_router.outbound_mode(),
        (OutboundMode::Rule, None)
    );
    assert_eq!(
        harness.source.current_selection("Pick").await.as_deref(),
        Some("A")
    );
    assert!(harness.source_scripts.enabled());
    assert!(harness.source_scripts.rewrite_enabled());
    assert!(!harness.source_scripts.capture_enabled());
    assert_eq!(harness.source_events.metrics().0, 0);
    assert_eq!(
        std::fs::read(harness.fixture.active.state_dir.join("script-store.json")).unwrap(),
        disk
    );
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_control_api_invalid_parameters_preserve_private_state() {
    let harness = EditorHarness::new().await;
    let output = harness.evaluate(
        r#"var result = [];
        function keep(v){result.push(v);}
        $httpAPI('POST', '/outbound', {mode:'proxy'}, keep);
        $httpAPI('POST', '/outbound/global', {policy:'missing'}, keep);
        $httpAPI('POST', '/outbound', {mode:'direct',policy:'missing'}, keep);
        $httpAPI('POST', '/outbound', {mode:'invalid'}, keep);
        $httpAPI('POST', '/policy_groups/select', {group_name:'Pick',policy:'missing'}, keep);
        $httpAPI('GET', '/policy_groups/select', {}, keep);
        $httpAPI('POST', '/features/scripting', {enabled:true}, keep);
        $httpAPI('POST', '/features/scripting', {enabled:'true'}, function(v){result.push(v);$done(result);});"#.into()
    ).await.unwrap();
    let values = output.value.as_array().unwrap();
    assert_eq!(values.len(), 8);
    for value in values {
        assert_eq!(value["ok"], false);
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|message| !message.is_empty())
        );
    }
    assert_eq!(harness.router.outbound_mode(), (OutboundMode::Rule, None));
    assert_eq!(
        harness.engine.current_selection("Pick").await.as_deref(),
        Some("A")
    );
    assert!(!harness.scripts.capture_enabled());
    assert!(harness.scripts.enabled());
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        0
    );
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_control_api_deadline_cancels_waiting_mutations() {
    let harness = EditorHarness::new().await;
    let lock = harness
        .scripts
        .deps()
        .unwrap()
        .editor
        .unwrap()
        .outbound_lock;
    let guard = lock.lock().await;
    let definition = ScriptDefinition::temporary(
        "$httpAPI('POST','/outbound',{mode:'direct'},function(v){$done(v);});".into(),
        ScriptKind::Generic,
        Duration::from_secs(1),
    )
    .unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(3),
        harness
            .dns
            .scope_proxy_editor_connectors(harness.scripts.evaluate(
                &definition,
                ScriptInput {
                    deadline: Some(Instant::now() + Duration::from_secs(1)),
                    ..ScriptInput::default()
                },
            )),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap_err();
    assert!(format!("{error:#}").contains("timed out"));
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(2))
        .await
        .unwrap();
    drop(guard);
    assert_eq!(harness.router.outbound_mode(), (OutboundMode::Rule, None));
    assert_eq!(
        harness.source_router.outbound_mode(),
        (OutboundMode::Rule, None)
    );
    assert_eq!(
        harness.scripts.deps().unwrap().events.unwrap().metrics().0,
        0
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn editor_script_control_api_does_not_fall_back_to_an_active_plane() {
    let harness = EditorHarness::new().await;
    for path in ["/v1/external_resources", "/v1/metrics", "/metrics"] {
        let path = serde_json::to_string(path).unwrap();
        let error = harness
            .evaluate(format!(
                "$httpAPI('GET',{path},{{}},function(v){{$done(v);}});"
            ))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("unsupported editor $httpAPI route"));
    }
    for path in [
        "/profiles/reload",
        "/external_resources/update",
        "/profiles/switch",
        "/stop",
        "/log/level",
        "/features/system_proxy",
        "/features/enhanced_mode",
        "/features/mitm",
        "/features/rewrite",
        "/features/capture",
        "/modules",
        "/v1evil/outbound",
    ] {
        let path = serde_json::to_string(path).unwrap();
        let error = harness
            .evaluate(format!(
                "$httpAPI('POST',{path},{{mode:'direct',enabled:true}},function(v){{$done(v);}});"
            ))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("unsupported editor $httpAPI route"));
    }
    assert_eq!(harness.router.outbound_mode().0, OutboundMode::Rule);
    assert_eq!(harness.source_router.outbound_mode().0, OutboundMode::Rule);
    assert_eq!(harness.source_events.metrics().0, 0);
    harness
        .dns
        .retire_proxy_editor_tasks(Duration::from_secs(1))
        .await
        .unwrap();
}

#[tokio::test]
async fn editor_script_fork_preserves_source_and_store_without_active_dependencies() {
    let root = std::env::temp_dir().join(format!(
        "spike-editor-script-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let store = ScriptStore::open(&root).unwrap();
    store.write("decision", Some("mock-original")).unwrap();
    let original_disk = std::fs::read(root.join("script-store.json")).unwrap();
    let definition = ScriptDefinition::temporary(
        "var before = $persistentStore.read('decision');\n\
         $persistentStore.write('mock-edited', 'decision');\n\
         $done({before: before, after: $persistentStore.read('decision')});"
            .into(),
        ScriptKind::Generic,
        Duration::from_secs(2),
    )
    .unwrap();
    let source = ScriptRuntime::new(vec![definition], store, 17);
    source.set_enabled(false);
    source.set_rewrite_enabled(false);
    source.set_capture_enabled(true);
    let source_router = Arc::new(Router::from_profile(
        &crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap(),
        root.clone(),
    ));
    source.deps.lock().unwrap().router = Some(Arc::clone(&source_router));
    let held = Arc::clone(&source.permits).acquire_owned().await.unwrap();
    let fork = source.fork_for_editor();
    assert_eq!(fork.generation, 17);
    assert!(!fork.enabled());
    assert!(!fork.rewrite_enabled());
    assert!(fork.capture_enabled());
    assert_eq!(fork.permits.available_permits(), MAX_CONCURRENT);
    assert!(!Arc::ptr_eq(&source.http_permits, &fork.http_permits));
    let deps = fork.deps().unwrap();
    assert!(deps.router.is_none());
    assert!(deps.engine.is_none());
    assert!(deps.dns.is_none());
    assert!(deps.geoip.is_none());
    assert!(deps.events.is_none());
    assert!(deps.control_plane.is_none());
    fork.set_enabled(true);
    fork.set_rewrite_enabled(true);
    fork.set_capture_enabled(false);
    let output = fork
        .evaluate(&fork.definitions()[0], ScriptInput::default())
        .await
        .unwrap();
    assert_eq!(output.value["before"], "mock-original");
    assert_eq!(output.value["after"], "mock-edited");
    assert_eq!(
        source.store.read("decision").as_deref(),
        Some("mock-original")
    );
    assert_eq!(
        std::fs::read(root.join("script-store.json")).unwrap(),
        original_disk
    );
    assert!(!source.enabled());
    assert!(!source.rewrite_enabled());
    assert!(source.capture_enabled());
    assert!(Arc::ptr_eq(
        &source.deps().unwrap().router.unwrap(),
        &source_router
    ));
    drop(held);
    std::fs::remove_dir_all(&root).unwrap();
    fork.store
        .write("decision", Some("mock-memory-only"))
        .unwrap();
    assert!(!root.exists());
    assert!(fork.store.write("invalid/key", Some("mock-value")).is_err());
    assert!(
        fork.store
            .write("decision", Some(&"x".repeat(4 * 1024 * 1024 + 1)))
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn editor_connector_context_reaches_script_blocking_worker_and_nested_runtime() {
    use crate::runtime::dns::ConnectorDnsContext;
    let context = ConnectorDnsContext::new(None);
    let expected = Arc::clone(&context);
    let permits = Arc::new(Semaphore::new(1));
    let permit = permits.acquire_owned().await.unwrap();
    let handle = tokio::runtime::Handle::current();
    let mut worker = None;
    context
        .scope(async {
            worker = Some(
                spawn_blocking_with_permit(permit, move || {
                    assert!(Arc::ptr_eq(
                        &ConnectorDnsContext::current().unwrap(),
                        &expected
                    ));
                    handle.block_on(async {
                        let expected = Arc::clone(&expected);
                        crate::runtime::dns::spawn_connector_task(
                            crate::runtime::dns::inherit_connector_dns(async move {
                                assert!(Arc::ptr_eq(
                                    &ConnectorDnsContext::current().unwrap(),
                                    &expected
                                ));
                            }),
                        )
                        .await
                        .unwrap();
                    });
                })
                .unwrap(),
            );
        })
        .await;
    worker.unwrap().await.unwrap();
    assert!(ConnectorDnsContext::current().is_none());
    tokio::task::spawn_blocking(|| {
        assert!(ConnectorDnsContext::current().is_none());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn timed_out_blocking_worker_keeps_its_permit_until_exit() {
    let permits = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = spawn_blocking_with_permit(permit, move || {
        let _ = started_tx.send(());
        release_rx.recv().unwrap();
    })
    .unwrap();
    started_rx.await.unwrap();

    assert!(
        tokio::time::timeout(Duration::from_millis(10), worker)
            .await
            .is_err()
    );
    assert_eq!(permits.available_permits(), 0);

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while permits.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn ungzip_stops_at_the_size_limit() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    let gzip = |len: usize| {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0_u8; len]).unwrap();
        encoder.finish().unwrap()
    };
    assert_eq!(
        ungzip_bytes(&gzip(MAX_UNGZIP)).map(|v| v.len()),
        Some(MAX_UNGZIP)
    );
    assert!(ungzip_bytes(&gzip(MAX_UNGZIP * 4)).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn set_timeout_floors_fractional_delays() {
    let dir = std::env::temp_dir().join(format!("spike-script-frac-{}", next_request_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = ScriptRuntime::new(Vec::new(), ScriptStore::open(&dir).unwrap(), 1);
    let definition = ScriptDefinition::temporary(
        "setTimeout(function() { $done({ok: true}); }, 1.75);".into(),
        ScriptKind::Generic,
        Duration::from_secs(5),
    )
    .unwrap();
    let output = runtime
        .evaluate(&definition, ScriptInput::default())
        .await
        .unwrap();
    assert_eq!(output.value["ok"], true);
    let _ = std::fs::remove_dir_all(&dir);
}
