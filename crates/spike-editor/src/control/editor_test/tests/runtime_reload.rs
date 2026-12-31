use super::*;

#[cfg(any(target_os = "macos", windows))]
#[tokio::test]
async fn managed_gateway_errors_remain_observable_and_disable_does_not_read_dirty_profile() {
    let fixture = Fixture::new();
    let plane = fixture.plane_with_default_listener(false).await;
    let revision = plane.status().revision;
    assert!(
        plane
            .set_gateway(true)
            .await
            .unwrap_err()
            .to_string()
            .contains("attached managed TUN")
    );
    let status = plane.status().gateway.unwrap();
    assert!(!status.forwarding_enabled);
    assert!(status.last_error.unwrap().contains("attached managed TUN"));
    assert_eq!(plane.status().revision, revision);
    let snapshot = plane.current();
    let original = std::fs::read(&fixture.active).unwrap();
    let config =
        crate::runtime::capture::gateway::GatewayRuntimeConfig::new(Default::default(), [])
            .with_helper_tun_plan(Some(crate::runtime::EmbeddedTunPlan {
                schema_version: 1,
                mtu: 1500,
                ipv4_address: "198.18.0.1/15".into(),
                ipv6_address: None,
                physical_interface: "mock-lan".into(),
                dns_server: "198.18.0.2".into(),
                capture_plan: serde_json::to_value(
                    crate::runtime::CapturePlanReport::compile(&snapshot.profile).plan,
                )
                .unwrap(),
            }));
    // A plan without its pre-capture DNS snapshot cannot be published.
    assert!(
        plane
            .set_embedded_tun_gateway(Some(config.clone()))
            .await
            .is_err()
    );
    assert_eq!(plane.status().revision, revision);
    assert_eq!(plane.status().gateway.unwrap().capture_ipv6_enabled, None);
    config.enable_managed_gateway();
    plane
        .transparent
        .gateway_config
        .store(Some(Arc::new(config.clone())));
    std::fs::write(&fixture.active, "[Rule]\nMOCK-INVALID-RULE\n").unwrap();
    assert!(plane.set_gateway(true).await.is_err());
    assert!(!config.managed_gateway_enabled());
    let status = plane.status().gateway.unwrap();
    assert!(!status.forwarding_enabled && !status.ipv6_forwarding_enabled);
    assert!(status.last_error.is_some());
    let status = plane.set_gateway(false).await.unwrap();
    assert!(!status.forwarding_enabled);
    assert!(status.last_error.is_none());
    assert!(status.interfaces.is_empty() && status.client_cidrs.is_empty());
    config.enable_managed_gateway();
    assert!(plane.set_embedded_tun_gateway(None).await.is_err());
    assert!(!config.managed_gateway_enabled());
    assert_eq!(plane.status().gateway.unwrap().capture_ipv6_enabled, None);
    std::fs::write(&fixture.active, original).unwrap();
    plane.set_embedded_tun_gateway(None).await.unwrap();
    assert!(plane.status().gateway.is_none());
}

#[tokio::test]
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
async fn network_tfo_changes_only_new_dials_and_rejects_failed_candidates() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new();
    let source = "[General]\nread-etc-hosts=false\ndns-server=192.0.2.53\n[Proxy]\nEnabled=direct,tfo=true\nDisabled=direct,tfo=false\n[Proxy Group]\nChoice=select,Enabled,Disabled\n[SSID Setting]\nSSID:Mock-On tfo-behaviour=force-enabled\nSSID:Mock-Off tfo-behaviour=force-disabled\nSSID:Mock-Auto tfo-behaviour=auto\nSSID:Invalid tfo-behaviour=force-disabled,encrypted-dns-server=tls://dns.example.test/private?key=mock-secret\n[Rule]\nFINAL,Choice\n";
    std::fs::write(&fixture.active, source).unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    plane
        .select_group_with_options("Choice", "Disabled", false)
        .await
        .unwrap();
    let network = |ssid: &str| {
        Some(crate::profile::SubnetNetwork {
            ssid: Some(ssid.into()),
            ..Default::default()
        })
    };
    plane.set_network_context(network("Mock-On")).await.unwrap();
    let original = plane.state.load_full();
    assert_eq!(original.engine.dial_options().tfo_override, Some(true));
    assert_eq!(original.dns.config().tfo_override, Some(true));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                stream.write_all(&request).await.unwrap();
            }
        });
        let mut stream = original
            .engine
            .dial("Disabled", "127.0.0.1", address.port())
            .await
            .unwrap();
        stream.write_all(b"one!").await.unwrap();
        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"one!");
        std::fs::write(&fixture.active, "not a valid profile").unwrap();
        plane
            .set_network_context(network("Mock-Off"))
            .await
            .unwrap();
        let next = plane.state.load_full();
        assert_eq!(next.engine.dial_options().tfo_override, Some(false));
        assert_eq!(next.dns.config().tfo_override, Some(false));
        assert_eq!(original.engine.dial_options().tfo_override, Some(true));
        assert_eq!(original.dns.config().tfo_override, Some(true));
        assert_eq!(
            next.engine.current_selection("Choice").await.as_deref(),
            Some("Disabled")
        );
        assert!(plane.set_network_context(network("Invalid")).await.is_err());
        assert!(Arc::ptr_eq(&next, &plane.state.load_full()));
        plane
            .set_network_context(network("Mock-Auto"))
            .await
            .unwrap();
        let automatic = plane.state.load_full();
        assert_eq!(automatic.engine.dial_options().tfo_override, None);
        assert_eq!(automatic.dns.config().tfo_override, None);
        assert!(automatic.engine.table().find_leaf("Enabled").unwrap().tfo);
        assert!(!automatic.engine.table().find_leaf("Disabled").unwrap().tfo);
        stream.write_all(b"two!").await.unwrap();
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"two!");
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn network_context_activation_uses_loaded_sources_and_retains_host_authority() {
    let fixture = Fixture::new();
    std::fs::write(fixture.root.join("event.js"), "$done({});").unwrap();
    std::fs::write(&fixture.active, "[General]\nread-etc-hosts=false\ndns-server=192.0.2.53\n[Script]\nNetwork=type=event,event-name=network-changed,script-path=event.js\nReload=type=event,event-name=profile-reloaded,script-path=event.js\n[SSID Setting]\nSSID:Mock dns-server=192.0.2.54\n[Rule]\nSUBNET,SSID:Mock,REJECT\nFINAL,DIRECT\n").unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let original = plane.state.load_full();
    let original_ssid = original.router.network_ssid();
    original.scripts.set_enabled(false);
    std::fs::write(&fixture.active, "not a valid profile").unwrap();
    let context = crate::profile::SubnetNetwork {
        ssid: Some("Mock".into()),
        ..Default::default()
    };
    let mut script_events = plane.script_event_receiver.lock().unwrap().take().unwrap();
    let result = plane
        .set_network_context(Some(context.clone()))
        .await
        .unwrap();
    assert_eq!(result.revision, Some(8));
    let next = plane.state.load_full();
    assert!(Arc::ptr_eq(&next.profile, &original.profile));
    assert!(Arc::ptr_eq(&next.general, &original.general));
    assert!(!Arc::ptr_eq(&next.router, &original.router));
    assert!(!Arc::ptr_eq(&next.scripts, &original.scripts));
    assert!(!next.scripts.enabled());
    next.scripts.set_enabled(true);
    assert!(original.scripts.enabled());
    assert_eq!(next.loaded_at_unix, original.loaded_at_unix);
    assert_eq!(
        next.dns.config().servers,
        vec!["192.0.2.54:53".parse::<std::net::SocketAddr>().unwrap()]
    );
    assert_eq!(next.router.network_ssid().as_deref(), Some("Mock"));
    assert_eq!(original.router.network_ssid(), original_ssid);
    assert_eq!(script_events.try_recv().unwrap().name, "network-changed");
    assert!(script_events.try_recv().is_err());
    assert_eq!(
        plane
            .set_network_context(Some(context))
            .await
            .unwrap()
            .revision,
        Some(8)
    );
    assert_eq!(plane.network_change_status().events_total, 1);
    plane.handle_network_change("test-native-observer").await;
    assert_eq!(
        plane
            .state
            .load()
            .network_context
            .as_ref()
            .unwrap()
            .ssid
            .as_deref(),
        Some("Mock")
    );
    assert_eq!(plane.status().revision, Some(8));
    let reset = plane.set_network_context(None).await.unwrap();
    assert!(reset.revision.unwrap() >= 8);
    assert!(!plane.host_network_provided.load(Ordering::Acquire));
}

#[tokio::test]
async fn invalid_selected_network_keeps_snapshot_authority_and_editor_revision() {
    let fixture = Fixture::new();
    std::fs::write(&fixture.active, "[General]\ndns-server=192.0.2.53\n[SSID Setting]\nSSID:Invalid encrypted-dns-server=tls://dns.example.test/private?key=mock-secret\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let original = plane.state.load_full();
    let revision = plane.read_editor_network_revision().unwrap();
    assert!(
        plane
            .set_network_context(Some(crate::profile::SubnetNetwork {
                ssid: Some("Invalid".into()),
                ..Default::default()
            }))
            .await
            .is_err()
    );
    assert!(Arc::ptr_eq(&original, &plane.state.load_full()));
    plane.verify_editor_network_revision(&revision).unwrap();
    assert!(!plane.host_network_provided.load(Ordering::Acquire));
    assert_eq!(plane.network_change_status().events_total, 0);
}

#[tokio::test]
async fn add_temporary_rule_returns_its_id_and_routes_ahead_of_profile_rules() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[Rule]\nDOMAIN-SUFFIX,example.test,REJECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let id = plane
        .add_temporary_rule("DOMAIN-SUFFIX,example.test,DIRECT,extended-matching".into())
        .await
        .unwrap();
    assert_eq!(
        plane.temporary_rules().last().map(|entry| entry.id),
        Some(id)
    );
    let request = crate::runtime::router::RequestMeta {
        host: "www.example.test".into(),
        ..Default::default()
    };
    assert_eq!(
        plane.state.load_full().router.match_policy(&request),
        "DIRECT"
    );
    assert!(
        plane
            .add_temporary_rule("DOMAIN,example.test,Missing".into())
            .await
            .is_err()
    );
    assert_eq!(plane.temporary_rules().len(), 1);
}

#[tokio::test]
async fn network_context_switch_rebinds_rules_groups_and_temporary_rules_together() {
    let fixture = Fixture::new();
    let source = "[General]\ndns-server=192.0.2.53\n[Proxy Group]\nNetwork=subnet,default=REJECT,SSID:Mock-A=DIRECT\nChoice=select,DIRECT,REJECT\n[SSID Setting]\nSSID:Mock-A dns-server=192.0.2.54\nSSID:Mock-B dns-server=192.0.2.55\n[Rule]\nSUBNET,SSID:Mock-A,DIRECT\nFINAL,Network\n";
    std::fs::write(&fixture.active, source).unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    plane
        .select_group_with_options("Choice", "REJECT", false)
        .await
        .unwrap();
    plane
        .change_temporary_rules(crate::runtime::control::TemporaryRuleChange::Add(
            "SUBNET,SSID:Mock-B,REJECT".into(),
        ))
        .await
        .unwrap();
    for name in ["Mock-A", "Mock-B"] {
        plane
            .set_network_context(Some(crate::profile::SubnetNetwork {
                ssid: Some(name.into()),
                ..Default::default()
            }))
            .await
            .unwrap();
        let snap = plane.state.load_full();
        let expected = if name == "Mock-A" { "DIRECT" } else { "REJECT" };
        let request = crate::runtime::router::RequestMeta {
            host: "target.example.test".into(),
            ..Default::default()
        };
        assert_eq!(snap.router.match_policy(&request), expected);
        assert_eq!(
            snap.engine.current_selection("Network").await.as_deref(),
            Some(expected)
        );
        assert_eq!(
            snap.engine.current_selection("Choice").await.as_deref(),
            Some("REJECT")
        );
        assert_eq!(snap.router.temporary_rule_count(), 1);
        let next_name = if name == "Mock-A" { "Mock-B" } else { "Mock-A" };
        plane
            .set_network_context(Some(crate::profile::SubnetNetwork {
                ssid: Some(next_name.into()),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert_eq!(snap.router.match_policy(&request), expected);
        assert_eq!(
            snap.engine.current_selection("Network").await.as_deref(),
            Some(expected)
        );
    }
    plane.reload().await.unwrap();
    assert_eq!(
        plane.state.load().router.network_ssid().as_deref(),
        Some("Mock-A")
    );
    assert_eq!(
        plane.state.load().dns.config().servers,
        vec!["192.0.2.54:53".parse().unwrap()]
    );
}

#[tokio::test]
#[cfg(feature = "scripting")]
async fn panels_fetch_loopback_urls_with_valid_ipv6_authority() {
    use crate::runtime::panel::PanelTrigger::Button;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (bind, route_option) in [
        ("127.0.0.1:0", ""),
        ("[::1]:0", ""),
        ("[::1]:0", ",policy:'DIRECT'"),
        ("[::1]:0", ", 'policy-descriptor':'direct'"),
    ] {
        let fixture = Fixture::new();
        let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
        let address = listener.local_addr().unwrap();
        // Even a failed literal-host parse must not query an external resolver.
        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let source = format!(
            "[General]\nipv6=true\ndns-server={}\n[Rule]\nFINAL,DIRECT\n\
             [Panel]\nStatus=title=Waiting,script-name=report\n\
             [Script]\nreport=type=generic,script-path=panel.js\n",
            dns.local_addr().unwrap(),
        );
        std::fs::write(&fixture.active, source).unwrap();
        let url = serde_json::to_string(&format!("http://{address}/probe?fixture=1")).unwrap();
        std::fs::write(
            fixture.root.join("panel.js"),
            format!(
            "$httpClient.get({{url:{url},timeout:1{route_option}}},function(error,response,data){{\
             $done({{title:'Result',content:error||data,style:error?'error':'good'}});}});"
            ),
        )
        .unwrap();
        let plane = fixture.plane_with_default_listener(false).await;
        plane.attach_current_runtime();
        let exchange = async {
            let (mut stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0 && request.len() + read <= 16384);
                request.extend_from_slice(&buffer[..read]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("GET /probe?fixture=1 HTTP/1.1\r\n"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains(&format!("\r\nhost: {address}\r\n"))
            );
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nmock-body",
                )
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(plane.refresh_panel("Status", Button), exchange);
        let result = result.unwrap();
        assert_eq!(result["panel"]["style"], "good", "{result}");
        assert_eq!(result["panel"]["content"], "mock-body");
        assert_eq!(result["panel"]["refreshing"], false);
        assert_eq!(plane.panels()["panels"][0]["content"], "mock-body");
    }
}

#[tokio::test]
#[cfg(feature = "scripting")]
async fn panels_use_generic_context_and_keep_successful_content_on_failure_and_reload() {
    use crate::runtime::panel::PanelTrigger::{AutoInterval, Button};
    let fixture = Fixture::new();
    let source = "[General]\ndns-server = 192.0.2.53\n[Rule]\nFINAL,DIRECT\n\
        [Panel]\nStatic = title=Static,content=Text\n\
        Dynamic = title=Initial,content=Fallback,script-name=report,update-interval=60\n\
        Manual = script-name=report\n\
        [Script]\nreport = type=generic,script-path=panel.js,argument=original\n";
    std::fs::write(&fixture.active, source).unwrap();
    std::fs::write(fixture.root.join("panel.js"), r#"
        if ($persistentStore.read('fail') === 'invalid') { $done({content:'missing title'}); }
        else if ($persistentStore.read('fail') === 'throw') { throw new Error('fixture failed'); }
        else {
            var count = Number($persistentStore.read('count') || '0') + 1;
            $persistentStore.write(String(count), 'count');
            $done({title:'Result',content:JSON.stringify({input:$input,trigger:$trigger,count,argument:$argument}),style:'good',icon:'bolt.fill','icon-color':'00AA11'});
        }
    "#).unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    plane.attach_current_runtime();
    let initial = plane.panels();
    assert_eq!(initial["panels"][0]["name"], "Static");
    assert_eq!(initial["panels"][1]["title"], "Initial");
    assert_eq!(initial["panels"][1]["refresh_due"], true);
    assert_eq!(initial["panels"][2]["refresh_due"], false);
    assert_eq!(
        plane.refresh_panel("Static", Button).await.unwrap()["panel"]["content"],
        "Text"
    );
    assert_eq!(
        plane.refresh_panel("Manual", AutoInterval).await.unwrap()["panel"]["title"],
        "Manual"
    );
    let first = plane.refresh_panel("Dynamic", AutoInterval).await.unwrap();
    assert_eq!(first["ok"], true);
    assert_eq!(first["panel"]["style"], "good");
    assert_eq!(first["panel"]["icon_color"], "00AA11");
    assert_eq!(first["panel"]["refresh_due"], false);
    assert_eq!(first["panel"]["refreshing"], false);
    assert!(first["panel"]["last_updated_at_unix"].as_u64().unwrap() > 0);
    let context: serde_json::Value =
        serde_json::from_str(first["panel"]["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        context,
        serde_json::json!({"input":{"purpose":"panel","position":"policy-selection","panelName":"Dynamic"},"trigger":"auto-interval","count":1,"argument":"original"})
    );
    assert_eq!(
        plane.refresh_panel("Dynamic", AutoInterval).await.unwrap(),
        first
    );
    let second = plane.refresh_panel("Dynamic", Button).await.unwrap();
    let context: serde_json::Value =
        serde_json::from_str(second["panel"]["content"].as_str().unwrap()).unwrap();
    assert_eq!(context["count"], 2);
    assert_eq!(context["trigger"], "button");
    for failure in ["invalid", "throw"] {
        plane
            .current()
            .scripts
            .persistent_store()
            .write("fail", Some(failure))
            .unwrap();
        let failed = plane.refresh_panel("Dynamic", Button).await.unwrap();
        assert_eq!(failed["ok"], false);
        assert_eq!(failed["panel"]["content"], second["panel"]["content"]);
        assert_eq!(
            failed["panel"]["last_updated_at_unix"],
            second["panel"]["last_updated_at_unix"]
        );
        assert!(failed["panel"]["error"].as_str().is_some());
    }
    plane
        .current()
        .scripts
        .persistent_store()
        .write("fail", None)
        .unwrap();
    let recovered = plane.refresh_panel("Dynamic", Button).await.unwrap();
    assert_eq!(recovered["ok"], true);
    assert!(recovered["panel"]["error"].is_null());
    let retained = plane.current();
    plane.reload().await.unwrap();
    assert_eq!(
        plane.panels()["panels"][1]["content"],
        recovered["panel"]["content"]
    );
    assert_eq!(plane.panels()["panels"][1]["refresh_due"], false);
    std::fs::write(
        &fixture.active,
        source.replace("argument=original", "argument=changed"),
    )
    .unwrap();
    plane.reload().await.unwrap();
    assert_eq!(plane.panels()["panels"][1]["title"], "Initial");
    assert_eq!(plane.panels()["panels"][1]["refresh_due"], true);
    assert_eq!(retained.panels.views().len(), 3);
    let updated = plane.refresh_panel("Dynamic", Button).await.unwrap();
    let context: serde_json::Value =
        serde_json::from_str(updated["panel"]["content"].as_str().unwrap()).unwrap();
    assert_eq!(context["argument"], "changed");
    assert!(plane.refresh_panel("Missing", Button).await.is_err());
    let restarted = fixture.plane_with_default_listener(false).await;
    assert_eq!(restarted.panels()["panels"][1]["title"], "Initial");
    assert_eq!(restarted.panels()["panels"][1]["refresh_due"], true);
}

#[tokio::test]
async fn reload_reads_edited_local_sets_and_retries_failed_local_resources() {
    let fixture = Fixture::new();
    let write = |name: &str, body: &str| std::fs::write(fixture.root.join(name), body).unwrap();
    write("local.list", "DOMAIN,a.example.test\n");
    write("hosts.txt", ".b.example.test\n");
    write("members.list", "A = http, 192.0.2.1, 80\n");
    std::fs::write(
        &fixture.active,
        "[Proxy Group]\nPP = select, policy-path=members.list\n\
        [Rule]\nRULE-SET,local.list,REJECT\nDOMAIN-SET,hosts.txt,REJECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let kind = |host: &str| {
        let request = serde_json::from_value(serde_json::json!({
            "host": host, "port": 443, "protocol": "TCP"
        }))
        .unwrap();
        let plane = plane.clone();
        async move {
            plane
                .explain_route(request)
                .await
                .unwrap()
                .matched_rule
                .kind
        }
    };
    let members = || plane.current().engine.table().groups["PP"].members.clone();
    assert_eq!(kind("a.example.test").await, "DOMAIN");
    assert_eq!(kind("x.b.example.test").await, "DOMAIN-SUFFIX");
    assert_eq!(members(), ["A"]);

    write("local.list", "DOMAIN,c.example.test\n");
    write("hosts.txt", ".d.example.test\n");
    write("members.list", "B = http, 192.0.2.2, 80\n");
    let reload = plane.reload().await.unwrap();
    assert_eq!(
        reload.classification,
        crate::runtime::ControlReloadClassification::HotApply
    );
    let mut fields: Vec<_> = reload
        .hot_applied
        .iter()
        .map(|c| c.field.as_str())
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["snapshot.groups", "snapshot.rules"]);
    assert_eq!(
        plane.reload().await.unwrap().classification,
        crate::runtime::ControlReloadClassification::NoChange
    );
    // A comment in a set file changes line numbers but no rule.
    write("local.list", "# note\nDOMAIN,c.example.test\n");
    assert_eq!(
        plane.reload().await.unwrap().classification,
        crate::runtime::ControlReloadClassification::NoChange
    );
    assert_eq!(kind("a.example.test").await, "FINAL");
    assert_eq!(kind("c.example.test").await, "DOMAIN");
    assert_eq!(kind("x.b.example.test").await, "FINAL");
    assert_eq!(kind("x.d.example.test").await, "DOMAIN-SUFFIX");
    assert_eq!(members(), ["B"]);

    // A missing local set fails the reload; the next reload reads it again.
    let revision = plane.current().revision;
    std::fs::remove_file(fixture.root.join("local.list")).unwrap();
    assert!(plane.reload().await.is_err());
    assert_eq!(plane.current().revision, revision);
    write("local.list", "DOMAIN,e.example.test\n");
    plane.reload().await.unwrap();
    assert_eq!(kind("e.example.test").await, "DOMAIN");

    // A missing policy-path file empties the group until it is back.
    std::fs::remove_file(fixture.root.join("members.list")).unwrap();
    plane.reload().await.unwrap();
    assert!(members().is_empty());
    write("members.list", "C = http, 192.0.2.3, 80\n");
    plane.reload().await.unwrap();
    assert_eq!(members(), ["C"]);
}

#[tokio::test]
#[cfg(feature = "scripting")]
async fn invalid_panel_reference_rejects_reload_without_replacing_cached_content() {
    use crate::runtime::panel::PanelTrigger::Button;
    let fixture = Fixture::new();
    let source = "[Rule]\nFINAL,DIRECT\n[Panel]\nStatus = title=Initial,script-name=report\n[Script]\nreport = type=generic,script-path=panel.js\n";
    std::fs::write(fixture.root.join("panel.js"), "$done({title:'Result'});").unwrap();
    std::fs::write(&fixture.active, source).unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    plane.attach_current_runtime();
    plane.refresh_panel("Status", Button).await.unwrap();
    let revision = plane.current().revision;
    for invalid in [
        source.replace("script-name=report", "script-name=missing"),
        source.replace("type=generic", "type=event,event-name=notification"),
    ] {
        std::fs::write(&fixture.active, invalid).unwrap();
        assert!(plane.reload().await.is_err());
        assert_eq!(plane.current().revision, revision);
        assert_eq!(plane.panels()["panels"][0]["title"], "Result");
    }
    std::fs::write(
        &fixture.active,
        source.replace("title=Initial", "title=Changed"),
    )
    .unwrap();
    let preview = plane.preview_reload().await;
    assert!(preview.ok);
    assert_eq!(
        preview.classification,
        crate::runtime::ControlReloadClassification::HotApply
    );
    assert!(
        preview
            .hot_applied
            .iter()
            .any(|change| change.field == "snapshot.panels")
    );
    let reload = plane.reload().await.unwrap();
    assert_eq!(
        reload.classification,
        crate::runtime::ControlReloadClassification::HotApply
    );
    assert_eq!(plane.panels()["panels"][0]["title"], "Changed");
}

#[tokio::test]
async fn rule_notifications_only_follow_used_rules_and_share_set_throttling() {
    let fixture = Fixture::new();
    std::fs::write(fixture.root.join("notify.js"), "$done();").unwrap();
    std::fs::write(
        &fixture.active,
        "[General]\nskip-proxy = skipped.example.test\n\
         [Script]\nNotify = type=event,event-name=notification,script-path=notify.js\n\
         [Ruleset Pair]\nDOMAIN,a.example.test\nDOMAIN,b.example.test\n\
         [Rule]\n\
         DOMAIN,pre.example.test,REJECT,pre-matching,notification-text=Pre\n\
         RULE-SET,Pair,REJECT,notification-text=Set matched\n\
         DOMAIN,c.example.test,REJECT,notification-text=Other\n\
         FINAL,REJECT,notification-text=Final\n",
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    plane.attach_current_runtime();
    let mut script_events = plane.take_script_events();
    let snapshot = plane.current();
    let meta = |host: &str| crate::runtime::router::RequestMeta {
        host: host.into(),
        port: 443,
        ..Default::default()
    };
    let explained = snapshot.router.match_detail(&meta("a.example.test"), None);
    assert_eq!(explained.policy, "REJECT");
    assert!(
        plane
            .events
            .snapshot(0, 100, Some("rule.notification"))
            .events
            .is_empty()
    );
    let fork = snapshot.router.fork_proxy_editor_context();
    fork.record_rule_use(&fork.match_detail(&meta("a.example.test"), None));
    assert!(
        plane
            .events
            .snapshot(0, 100, Some("rule.notification"))
            .events
            .is_empty()
    );
    for host in [
        "a.example.test",
        "b.example.test",
        "a.example.test",
        "c.example.test",
        "other.example.test",
        "pre.example.test",
    ] {
        let route = crate::runtime::inbound::resolve_policy_meta(
            &snapshot.general,
            &snapshot.router,
            &snapshot.dns,
            &snapshot.geoip,
            meta(host),
        )
        .await;
        assert_eq!(route.policy, "REJECT");
    }
    let notifications = plane.events.snapshot(0, 100, Some("rule.notification"));
    assert_eq!(notifications.events.len(), 4);
    for (event, body) in notifications
        .events
        .iter()
        .zip(["Set matched", "Other", "Final", "Pre"])
    {
        assert_eq!(event.category, "rule");
        assert_eq!(event.data["body"], body);
        assert_eq!(event.data["title"], "Rule matched");
        assert_eq!(event.data["subtitle"], "");
        assert!(
            event.data["identifier"]
                .as_str()
                .unwrap()
                .starts_with("spike-rule-")
        );
        let queued = script_events.try_recv().unwrap();
        assert_eq!(queued.name, "notification");
        assert_eq!(queued.data, event.data);
    }
    assert!(script_events.try_recv().is_err());
    let parent_rule = notifications.events[0].data["rule"].as_str().unwrap();
    assert!(parent_rule.starts_with("RULE-SET,Pair,REJECT"));
    assert_eq!(
        snapshot
            .router
            .rule_declaration_usage()
            .map(|(_, hits)| hits)
            .sum::<u64>(),
        6
    );
    let skipped = crate::runtime::inbound::resolve_policy_meta(
        &snapshot.general,
        &snapshot.router,
        &snapshot.dns,
        &snapshot.geoip,
        meta("skipped.example.test"),
    )
    .await;
    assert_eq!(skipped.rule, "SKIP-PROXY");
    assert_eq!(
        plane
            .events
            .snapshot(0, 100, Some("rule.notification"))
            .events
            .len(),
        4
    );

    snapshot
        .router
        .set_outbound_mode(crate::runtime::OutboundMode::Direct, None);
    let direct = snapshot.router.match_detail(&meta("c.example.test"), None);
    snapshot.router.record_rule_use(&direct);
    assert_eq!(direct.policy, "DIRECT");
    assert_eq!(
        plane
            .events
            .snapshot(0, 100, Some("rule.notification"))
            .events
            .len(),
        4
    );
    snapshot
        .router
        .set_outbound_mode(crate::runtime::OutboundMode::Rule, None);
    snapshot.router.replace_temporary_rules(
        vec![crate::runtime::router::TemporaryRuleEntry {
            id: 1,
            rule: "DOMAIN,temp.example.test,REJECT,notification-text=Temporary,notification-interval=0".into(),
        }], 2, &snapshot.profile,
    ).unwrap();
    for _ in 0..2 {
        let detail = snapshot
            .router
            .match_detail(&meta("temp.example.test"), None);
        snapshot.router.record_rule_use(&detail);
    }
    assert_eq!(
        plane
            .events
            .snapshot(0, 100, Some("rule.notification"))
            .events
            .len(),
        6
    );
    drop(snapshot);
    drop(script_events);
    drop(plane);
}

#[cfg(unix)]
#[tokio::test]
async fn bundled_geodata_survives_reload_and_guards_draft_source_changes() {
    let fixture = Fixture::new();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fixtures");
    let country = fixture.root.join("Bundled-Country.mmdb");
    let asn = fixture.root.join("Bundled-ASN.mmdb");
    let country_bytes = std::fs::read(fixtures.join("GeoLite2-Country-Test.mmdb")).unwrap();
    let asn_bytes = std::fs::read(fixtures.join("GeoLite2-ASN-Test.mmdb")).unwrap();
    std::fs::write(&country, &country_bytes).unwrap();
    std::fs::write(&asn, &asn_bytes).unwrap();
    let bundled = crate::runtime::BundledGeodata {
        country: Some(country.clone()),
        asn: Some(asn.clone()),
    };
    let plane = fixture.plane_with_bundled(&bundled, false).await;
    assert_eq!(plane.bundled_geodata, bundled);
    let retained = plane.current();
    assert!(retained.geoip.loaded());
    assert!(retained.geoip.asn_database_info().is_some());
    plane.reload().await.unwrap();
    assert_eq!(plane.current().geoip.bundled(), &bundled);
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, plane.current().revision)
        .await
        .unwrap();
    let mut storage = draft_storage(&fixture);
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(inputs, &definition, storage.lease().unwrap())
        .await
        .unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    std::fs::write(&country, &asn_bytes).unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    assert_eq!(
        draft.snapshot.geoip.database_info().unwrap().0,
        "GeoLite2-Country"
    );
    assert_eq!(
        retained.geoip.database_info().unwrap().0,
        "GeoLite2-Country"
    );
    std::fs::write(&country, &country_bytes).unwrap();
    EditorControl::new(&plane)
        .verify_editor_draft_configuration(&draft)
        .await
        .unwrap();
    std::fs::write(
        crate::runtime::geoip::db_path(&fixture.directories.cache_dir),
        &country_bytes,
    )
    .unwrap();
    assert!(
        EditorControl::new(&plane)
            .verify_editor_draft_configuration(&draft)
            .await
            .is_err()
    );
    drop(draft);
    storage.cleanup().unwrap();
    assert_eq!(std::fs::read(&country).unwrap(), country_bytes);
    assert_eq!(std::fs::read(&asn).unwrap(), asn_bytes);
}

#[tokio::test]
async fn scripts_read_the_traffic_speed_history() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    for path in ["/v1/traffic/speed", "/traffic/speed"] {
        let speed = plane
            .call_surge_http_api("get", path, serde_json::json!({}))
            .await
            .unwrap();
        for key in ["in", "out"] {
            assert!(speed[key].is_u64(), "{path} {key}: {speed}");
        }
        for key in ["downloadSpeedHistory", "uploadSpeedHistory"] {
            let history = speed[key].as_array().unwrap();
            assert_eq!(history.len(), 60, "{path} {key}");
            assert!(
                history.iter().all(serde_json::Value::is_u64),
                "{path} {key}"
            );
        }
        assert_eq!(speed["in"], speed["downloadSpeedHistory"][59], "{path}");
        assert_eq!(speed["out"], speed["uploadSpeedHistory"][59], "{path}");
    }
}

#[tokio::test(start_paused = true)]
async fn compatible_metrics_read_shared_counters_and_only_active_bans() {
    use std::time::Duration;
    use tokio::time::Instant;

    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let connection = plane
        .conn_log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "Mock \\\"Policy\nNext".into(),
            "connect",
        )
        .await;
    connection.activity_marker().add_upload_bytes(12);
    connection.activity_marker().add_download_bytes(34);
    {
        let mut tracker = plane.security_bans.lock().unwrap();
        let expired = Instant::now() - Duration::from_secs(601);
        for _ in 0..5 {
            tracker.record_failure("192.0.2.4".parse().unwrap(), expired);
            tracker.record_failure("192.0.2.5".parse().unwrap(), Instant::now());
        }
    }
    let native = plane.metrics().await;
    let text = plane.surge_metrics().await;
    for name in [
        "surge_build_info",
        "surge_uptime_seconds",
        "surge_memory_bytes",
        "surge_active_requests",
        "surge_dns_cache_entries",
        "surge_active_bans",
    ] {
        assert!(text.contains(&format!("# TYPE {name} gauge\n")), "{text}");
    }
    assert!(text.contains("spike_build_info{"));
    assert!(text.contains("surge_active_requests 1\n"));
    assert!(text.contains("surge_active_bans 1\n"));
    assert!(text.contains(&format!(
        "surge_dns_cache_entries {}\n",
        native.dns.cache_entries
    )));
    assert!(
        text.contains("surge_policy_out_bytes_total{policy=\"Mock \\\\\\\"Policy\\nNext\"} 12\n"),
        "{text}"
    );
    assert!(
        text.contains("surge_policy_in_bytes_total{policy=\"Mock \\\\\\\"Policy\\nNext\"} 34\n"),
        "{text}"
    );
    assert!(!text.contains("192.0.2."));
    plane.security_bans.lock().unwrap().clear_all();
    let script = plane
        .call_surge_http_api("GET", "/v1/metrics", serde_json::json!({}))
        .await
        .unwrap();
    assert!(script.as_str().unwrap().contains("surge_active_bans 0\n"));
    let without_memory = crate::runtime::control::api::compatible_prometheus_metrics(
        &native,
        None,
        0,
        &Default::default(),
    );
    assert!(
        !without_memory
            .lines()
            .any(|line| line.starts_with("surge_memory_bytes "))
    );
}

#[tokio::test]
#[cfg(target_os = "macos")]
async fn physical_tcp_interface_totals_survive_reload_and_profile_switch_not_restart() {
    use spike_transport::PhysicalTrafficSnapshot;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = Fixture::new();
    let plane = fixture.plane_with_default_listener(false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let retained = plane.current();
    let mut stream = retained
        .engine
        .dial("DIRECT", "127.0.0.1", port)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    stream.write_all(b"first").await.unwrap();
    let mut payload = [0; 5];
    peer.read_exact(&mut payload).await.unwrap();
    peer.write_all(&payload).await.unwrap();
    stream.read_exact(&mut payload).await.unwrap();
    let first = plane
        .conn_log
        .runtime_metrics()
        .interface_traffic_snapshot();
    assert_eq!(
        first.interfaces,
        vec![(
            "lo0".into(),
            PhysicalTrafficSnapshot {
                received_bytes: 5,
                sent_bytes: 5
            }
        )]
    );
    assert_eq!(first.unattributed, PhysicalTrafficSnapshot::default());
    let text = plane.surge_metrics().await;
    assert!(text.contains("surge_interface_in_bytes_total{interface=\"lo0\"} 5\n"));
    assert!(text.contains("surge_interface_out_bytes_total{interface=\"lo0\"} 5\n"));
    let script = plane
        .call_surge_http_api("GET", "/v1/metrics", serde_json::json!({}))
        .await
        .unwrap();
    assert!(
        script
            .as_str()
            .unwrap()
            .contains("surge_interface_out_bytes_total{interface=\"lo0\"} 5\n")
    );

    plane.reload().await.unwrap();
    assert!(!Arc::ptr_eq(&retained, &plane.current()));
    stream.write_all(b"second").await.unwrap();
    let mut payload = [0; 6];
    peer.read_exact(&mut payload).await.unwrap();
    peer.write_all(&payload).await.unwrap();
    stream.read_exact(&mut payload).await.unwrap();
    let expected = plane
        .conn_log
        .runtime_metrics()
        .interface_traffic_snapshot();
    assert_eq!(
        expected.interfaces[0].1,
        PhysicalTrafficSnapshot {
            received_bytes: 11,
            sent_bytes: 11
        }
    );
    drop(stream);
    assert_eq!(peer.read(&mut payload).await.unwrap(), 0);
    plane.switch_named_profile("Edited").await.unwrap();
    assert_eq!(
        plane
            .conn_log
            .runtime_metrics()
            .interface_traffic_snapshot(),
        expected
    );
    let restarted = fixture.plane_with_default_listener(false).await;
    assert!(
        restarted
            .conn_log
            .runtime_metrics()
            .interface_traffic_snapshot()
            .interfaces
            .is_empty()
    );
    assert!(
        !restarted
            .surge_metrics()
            .await
            .lines()
            .any(|line| line.starts_with("surge_interface_in_bytes_total{"))
    );
}

#[tokio::test]
async fn process_policy_totals_survive_reload_and_profile_switch_but_not_a_new_engine() {
    let fixture = Fixture::new();
    let plane = fixture.plane_with_default_listener(false).await;
    let connection = plane
        .conn_log
        .start(
            "127.0.0.1:10000".into(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "connect",
        )
        .await;
    connection.activity_marker().add_upload_bytes(10);
    connection.activity_marker().add_download_bytes(20);
    let expected = vec![crate::runtime::ControlTrafficRank {
        label: "DIRECT".into(),
        upload_bytes: 10,
        download_bytes: 20,
    }];
    assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
    let retained = plane.current();
    plane.reload().await.unwrap();
    assert!(!Arc::ptr_eq(&retained, &plane.current()));
    assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
    plane.conn_log.finish(connection.id(), true, None).await;
    assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
    plane.switch_named_profile("Edited").await.unwrap();
    assert!(plane.current_stores().is_profile(&fixture.edited).await);
    assert_eq!(plane.metrics().await.policy_traffic_totals, expected);
    let mut legacy = serde_json::to_value(plane.metrics().await).unwrap();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("policy_traffic_totals");
    assert!(
        serde_json::from_value::<crate::runtime::ControlMetrics>(legacy)
            .unwrap()
            .policy_traffic_totals
            .is_empty()
    );
    let restarted = fixture.plane_with_default_listener(false).await;
    assert!(restarted.metrics().await.policy_traffic_totals.is_empty());
}

#[tokio::test]
async fn reload_releases_transports_pooled_by_a_retained_snapshot() {
    use crate::runtime::outbound::snell::v6::{Mode, reuse};
    use crate::runtime::stream::AnyStream;
    use spike_snell::v6::SnellV6Client;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const PSK: &[u8] = b"retained-snapshot-psk";
    let fixture = Fixture::new();
    let plane = fixture.plane_with_default_listener(false).await;
    // A live client connection holds its accept-time snapshot.
    let retained = plane.current();
    let scope = format!("{:p}:Proxy", &*retained.engine);
    let client = SnellV6Client::new(PSK.to_vec(), Vec::new(), Mode::Default);
    let (local, remote) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        spike_snell::test_support::serve_reuse_session(
            AnyStream::new(remote),
            PSK,
            Mode::Default,
            1,
        )
        .await
        .unwrap()
    });
    let mut stream = reuse::dial_reused(
        client.clone(),
        &scope,
        "snell.example.test",
        4400,
        reuse::V6Target {
            host: "target.example.test",
            port: 443,
            deadline: std::time::Duration::from_secs(5),
        },
        |_| None,
        || async move { Ok(AnyStream::new(local)) },
    )
    .await
    .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut echo = [0; 4];
    stream.read_exact(&mut echo).await.unwrap();
    stream.shutdown().await.unwrap();
    let _ = stream.read_to_end(&mut Vec::new()).await;
    drop(stream);
    assert_eq!(
        reuse::ready_session_count(&client, &scope, "snell.example.test", 4400),
        1
    );

    plane.reload().await.unwrap();

    assert_eq!(
        reuse::ready_session_count(&client, &scope, "snell.example.test", 4400),
        0
    );
    assert_eq!(server.await.unwrap(), 1);
    drop(retained);
}

#[tokio::test]
async fn managed_update_publishes_cache_only_with_valid_snapshot() {
    let fixture = Fixture::new();
    let original = managed_text("DIRECT");
    std::fs::write(&fixture.active, &original).unwrap();
    seed_managed_cache(&fixture, &original);
    let plane = fixture.plane_with_default_listener(false).await;
    let retained = plane.current();
    let _lock = plane.reload_lock.lock().await;
    let invalid = managed_text("Missing");
    assert!(
        plane
            .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &invalid,)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), original);
    assert_eq!(managed_cache(&fixture).await, original.as_bytes());
    assert_eq!(plane.current().revision, 7);

    let updated = managed_text("REJECT");
    assert!(
        plane
            .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated,)
            .await
            .unwrap()
    );
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
    assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
    assert_eq!(plane.current().revision, 8);
    assert_eq!(retained.revision, 7);
    assert!(plane.current().profile.sections.iter().any(|section| {
        section.name == "Rule" && section.entries.iter().any(|entry| {
            matches!(entry, crate::profile::Entry::List { value, .. } if value == "FINAL,REJECT")
        })
    }));
    plane
        .reload_snapshot_locked(false, false, false)
        .await
        .unwrap();
    assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
}

#[tokio::test]
async fn managed_cache_staging_is_abandoned_when_snapshot_load_fails() {
    let fixture = Fixture::new();
    let original = managed_text("DIRECT");
    std::fs::write(&fixture.active, &original).unwrap();
    seed_managed_cache(&fixture, &original);
    let plane = fixture.plane_with_default_listener(false).await;
    let _lock = plane.reload_lock.lock().await;
    plane
        .reload_snapshot_locked(false, false, false)
        .await
        .unwrap();
    let pointer = fixture.directories.cache_dir.join("remote-cache.json");
    let previous_pointer = std::fs::read(&pointer).unwrap();
    let invalid = managed_text("Missing");
    std::fs::write(&fixture.active, &invalid).unwrap();
    assert!(
        plane
            .reload_managed_profile_locked(&fixture.active, MANAGED_URL, &invalid,)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&pointer).unwrap(), previous_pointer);
    assert_eq!(managed_cache(&fixture).await, original.as_bytes());
    assert_eq!(plane.current().revision, 8);
}

#[tokio::test]
async fn managed_update_restores_root_when_cache_preparation_fails_and_can_retry() {
    let fixture = Fixture::new();
    let original = managed_text("DIRECT");
    let updated = managed_text("REJECT");
    std::fs::write(&fixture.active, &original).unwrap();
    std::fs::write(&fixture.edited, &updated).unwrap();
    seed_managed_cache(&fixture, &original);
    let plane = fixture.plane_with_default_listener(false).await;
    let _lock = plane.reload_lock.lock().await;
    plane
        .validate_profile_candidate_locked(&fixture.edited, None)
        .await
        .unwrap();

    let obstacle = fixture.directories.cache_dir.join("remote-generations");
    std::fs::write(&obstacle, b"mock cache obstacle").unwrap();
    let error = plane
        .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("remote-generations"));
    assert_eq!(std::fs::read(&obstacle).unwrap(), b"mock cache obstacle");
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), original);
    assert_eq!(managed_cache(&fixture).await, original.as_bytes());
    assert_eq!(plane.current().revision, 7);
    assert!(
        !fixture
            .directories
            .cache_dir
            .join("remote-cache.json")
            .exists()
    );

    std::fs::remove_file(&obstacle).unwrap();
    assert!(
        plane
            .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated,)
            .await
            .unwrap()
    );
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
    assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
    assert_eq!(plane.current().revision, 8);
}

#[tokio::test]
async fn managed_refresh_uses_the_instance_cache() {
    let fixture = Fixture::new();
    std::fs::write(&fixture.active, managed_text("DIRECT")).unwrap();
    let updated = managed_text("REJECT");
    seed_managed_cache(&fixture, &updated);
    let plane = fixture.plane_with_default_listener(false).await;
    assert!(plane.refresh_managed_profile(false).await.unwrap());
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
    assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
    assert_eq!(plane.current().revision, 8);
}

#[tokio::test]
async fn managed_update_preserves_nested_resources_and_parameterized_modules() {
    use crate::runtime::provider::{cache_generation::CacheRead, remote_cache};
    use crate::runtime::router::RequestMeta;

    let fixture = Fixture::new();
    let include = "https://profiles.example.test/nodes";
    let nested = "https://profiles.example.test/nested";
    let rules = "https://resources.example.test/rules";
    let resources = [
        ("include", include, format!("[Proxy]\n#!include {nested}\n")),
        ("include", nested, "[Proxy]\nCached = direct\n".to_owned()),
        (
            "ruleset",
            rules,
            "DOMAIN,resource.example.test\n".to_owned(),
        ),
    ];
    for (namespace, url, text) in &resources {
        let path = remote_cache::cache_file(&fixture.directories.cache_dir, namespace, url);
        crate::runtime::directories::ensure_private_directory(path.parent().unwrap()).unwrap();
        remote_cache::write_cache_atomic(&path, text.as_bytes()).unwrap();
    }
    let module = fixture.root.join("Overrides.sgmodule");
    let module_text = "#!arguments=host=default.example.test\n[Rule]\nDOMAIN,%host%,REJECT\n";
    std::fs::write(&module, module_text).unwrap();
    let text = |policy: &str| {
        format!(
            "#!MANAGED-CONFIG {MANAGED_URL}\n[General]\ndns-server = 192.0.2.53\n\
        [Proxy]\n#!include {include}\n[Module]\n\
        Overrides = Overrides.sgmodule,host=module.example.test\n[Rule]\n\
        RULE-SET,{rules},REJECT\nDOMAIN,root.example.test,{policy}\nFINAL,Cached\n"
        )
    };
    let original = text("DIRECT");
    std::fs::write(&fixture.active, &original).unwrap();
    seed_managed_cache(&fixture, &original);
    let plane = fixture.plane_with_default_listener(false).await;
    let retained = plane.current();
    let policy = |snapshot: &RuntimeSnapshot, host: &str| {
        snapshot.router.match_policy(&RequestMeta {
            host: host.to_owned(),
            port: 443,
            ..Default::default()
        })
    };
    let _lock = plane.reload_lock.lock().await;
    assert!(
        plane
            .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &text("Missing"),)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), original);
    assert_eq!(managed_cache(&fixture).await, original.as_bytes());
    assert_eq!(plane.current().revision, 7);
    assert_eq!(policy(&plane.current(), "root.example.test"), "DIRECT");

    let updated = text("REJECT");
    assert!(
        plane
            .apply_managed_profile_download_locked(&fixture.active, MANAGED_URL, &updated,)
            .await
            .unwrap()
    );
    assert_eq!(plane.current().revision, 8);
    assert_eq!(policy(&retained, "root.example.test"), "DIRECT");
    for snapshot in [Arc::clone(&plane.current()), fixture.snapshot(9).await] {
        assert_eq!(policy(&snapshot, "root.example.test"), "REJECT");
        assert_eq!(policy(&snapshot, "module.example.test"), "REJECT");
        assert_eq!(policy(&snapshot, "resource.example.test"), "REJECT");
        assert_eq!(policy(&snapshot, "default.example.test"), "Cached");
        assert_eq!(policy(&snapshot, "unmatched.example.test"), "Cached");
        assert!(snapshot.engine.table().has_policy("Cached"));
    }
    assert_eq!(std::fs::read_to_string(&module).unwrap(), module_text);
    assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), updated);
    assert_eq!(managed_cache(&fixture).await, updated.as_bytes());
    let reader = CacheRead::open(&fixture.directories.cache_dir)
        .await
        .unwrap();
    for (namespace, url, text) in &resources {
        assert_eq!(
            std::fs::read(remote_cache::cache_file(&reader.root, namespace, url)).unwrap(),
            text.as_bytes()
        );
    }
}

#[tokio::test]
async fn module_inventory_reports_lines_loaded_with_declaration_arguments() {
    let fixture = Fixture::new();
    let module = fixture.root.join("Overrides.sgmodule");
    let module_text = "#!name=Overrides\n#!arguments=host:default.example.test\n[Rule]\nDOMAIN,{{{host}}},REJECT\n";
    std::fs::write(&module, module_text).unwrap();
    std::fs::write(
        &fixture.active,
        "[General]\ndns-server = 192.0.2.53\n[Module]\n\
        Overrides = Overrides.sgmodule,host=module.example.test\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane_with_default_listener(false).await;
    let listing = plane.list_modules().unwrap();
    let entry = listing["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["name"] == "Overrides")
        .unwrap();
    assert_eq!(entry["type"], "local");
    assert_eq!(entry["argument_names"], serde_json::json!(["host"]));
    assert_eq!(
        entry["sections"],
        serde_json::json!([{"name": "Rule", "lines": ["DOMAIN,module.example.test,REJECT"]}])
    );
    assert!(entry.get("text").is_none());
    let detail = plane.module_detail("Overrides", Some("local")).unwrap();
    assert_eq!(detail["module"]["text"], module_text);
    assert!(plane.module_detail("Overrides", Some("installed")).is_err());
    assert!(plane.module_detail("Missing", None).is_err());
}

#[tokio::test]
async fn route_explanation_reports_rule_source_and_set_entries_innermost_first() {
    let fixture = Fixture::new();
    std::fs::write(
        fixture.root.join("Blocks.sgmodule"),
        "#!name=Blocks\n[Rule]\nDOMAIN,module.example.test,REJECT\n",
    )
    .unwrap();
    std::fs::write(
        fixture.root.join("outer.list"),
        "# outer\nRULE-SET,inner.list\nDOMAIN,outer.example.test\n",
    )
    .unwrap();
    std::fs::write(
        fixture.root.join("inner.list"),
        "# inner\nDOMAIN-SET,hosts.txt\n",
    )
    .unwrap();
    std::fs::write(
        fixture.root.join("hosts.txt"),
        "# hosts\n\n.deep.example.test\n",
    )
    .unwrap();
    std::fs::write(
        &fixture.active,
        "[General]\ndns-server = 192.0.2.53\n[Module]\nBlocks = Blocks.sgmodule\n\
        [Rule]\nDOMAIN,profile.example.test,DIRECT\nRULE-SET,outer.list,REJECT\n\
        RULE-SET,Inline,DIRECT\nFINAL,DIRECT\n[Ruleset Inline]\nDOMAIN,inline.example.test\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let explain = |host: &str| {
        let request = serde_json::from_value(serde_json::json!({
            "host": host, "port": 443, "protocol": "TCP"
        }))
        .unwrap();
        let plane = plane.clone();
        async move { plane.explain_route(request).await.unwrap().matched_rule }
    };
    let active = fixture.active.display().to_string();

    let source = explain("profile.example.test").await.source.unwrap();
    assert_eq!(source.kind, "profile");
    assert_eq!(source.file.as_deref(), Some(active.as_str()));
    assert_eq!(source.line, 6);
    assert!(source.sets.is_empty());

    let source = explain("module.example.test").await.source.unwrap();
    assert_eq!(source.kind, "module");
    assert_eq!(source.module.as_deref(), Some("Blocks"));
    assert_eq!(source.file, None);
    assert_eq!(source.line, 3);

    let source = explain("a.deep.example.test").await.source.unwrap();
    assert_eq!((source.kind.as_str(), source.line), ("profile", 7));
    let sets = source
        .sets
        .iter()
        .map(|set| {
            (
                set.set_type.as_str(),
                set.source.as_str(),
                set.line,
                set.entry.as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        sets,
        [
            ("DOMAIN-SET", "hosts.txt", Some(3), ".deep.example.test"),
            ("RULE-SET", "inner.list", Some(2), "DOMAIN-SET,hosts.txt"),
            ("RULE-SET", "outer.list", Some(2), "RULE-SET,inner.list"),
        ]
    );

    let source = explain("outer.example.test").await.source.unwrap();
    assert_eq!(source.sets.len(), 1);
    assert_eq!(source.sets[0].line, Some(3));
    assert_eq!(source.sets[0].entry, "DOMAIN,outer.example.test");

    let source = explain("inline.example.test").await.source.unwrap();
    assert_eq!(source.line, 8);
    assert_eq!(source.sets[0].source, "Inline");
    assert_eq!(source.sets[0].entry, "DOMAIN,inline.example.test");

    assert!(
        explain("final.example.test")
            .await
            .source
            .is_some_and(|source| source.sets.is_empty())
    );
}

#[tokio::test]
async fn geodata_status_reads_active_metadata_without_refreshing() {
    let fixture = Fixture::new();
    std::fs::write(&fixture.active, "[General]\ndns-server = 192.0.2.53\ngeoip-maxmind-url = https://country.example.test/database.mmdb\ndisable-geoip-db-auto-update = true\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let cache = crate::runtime::geoip::db_path(&fixture.directories.cache_dir);
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/GeoLite2-Country-Test.mmdb");
    std::fs::copy(source, &cache).unwrap();
    let before = std::fs::read(&cache).unwrap();
    let profile = std::fs::read(&fixture.active).unwrap();
    let modified = std::fs::metadata(&cache).unwrap().modified().unwrap();
    let plane = fixture.plane().await;
    let status = plane.status();
    assert_eq!(status.revision, Some(7));
    assert!(status.geoip_loaded);
    let geodata = status.geodata.unwrap();
    assert!(!geodata.automatic_updates);
    assert!(geodata.country.loaded);
    assert!(geodata.country.update_source_configured);
    assert_eq!(
        geodata.country.database_type.as_deref(),
        Some("GeoLite2-Country")
    );
    assert_eq!(
        geodata.country.cache_modified_unix,
        Some(
            modified
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        )
    );
    assert!(!geodata.asn.loaded);
    assert!(!geodata.asn.update_source_configured);
    assert_eq!(std::fs::read(&cache).unwrap(), before);
    assert_eq!(std::fs::read(&fixture.active).unwrap(), profile);
    assert_eq!(
        std::fs::metadata(&cache).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(plane.current().revision, 7);
}

#[tokio::test]
async fn geodata_manual_update_does_not_require_automatic_updates() {
    for (database, key) in [
        (
            crate::runtime::ControlGeodataDatabase::Country,
            "geoip-maxmind-url",
        ),
        (
            crate::runtime::ControlGeodataDatabase::Asn,
            "asn-maxmind-url",
        ),
    ] {
        for disabled in [false, true] {
            let fixture = Fixture::new();
            let source = format!(
                "[General]\nmixed-port=0\n{key}=file:///mock.mmdb\ndisable-geoip-db-auto-update={disabled}\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&fixture.active, &source).unwrap();
            let plane = fixture.plane().await;
            let baseline = plane.current();
            let stores = plane.current_stores();
            let refresh = plane.provider_refresh_status();
            let error = plane.update_geodata(database).await.unwrap_err();
            assert!(format!("{error:#}").contains("update selected geodata database"));
            assert!(Arc::ptr_eq(&plane.current(), &baseline));
            assert!(Arc::ptr_eq(&plane.current_stores(), &stores));
            assert_eq!(plane.provider_refresh_status(), refresh);
            assert_eq!(std::fs::read_to_string(&fixture.active).unwrap(), source);
            assert!(!crate::runtime::geoip::db_path(&fixture.directories.cache_dir).exists());
            assert!(!crate::runtime::geoip::asn_db_path(&fixture.directories.cache_dir).exists());
        }
    }
}

#[tokio::test]
async fn geodata_manual_update_rejects_a_stale_profile_before_download() {
    let fixture = Fixture::new();
    std::fs::write(
        &fixture.active,
        "[General]\nmixed-port=0\ngeoip-maxmind-url=file:///mock.mmdb\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let plane = fixture.plane().await;
    let baseline = plane.current();
    let stale = fixture.root.join("Other.conf");
    for database in [
        crate::runtime::ControlGeodataDatabase::Country,
        crate::runtime::ControlGeodataDatabase::Asn,
    ] {
        let error = plane
            .update_geodata_if_profile_matches(database, Some(&stale))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Active configuration changed"));
        assert!(!format!("{error:#}").contains("update selected geodata database"));
        assert!(Arc::ptr_eq(&plane.current(), &baseline));
    }
    let error = plane
        .update_geodata_if_profile_matches(
            crate::runtime::ControlGeodataDatabase::Country,
            Some(&fixture.active),
        )
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("update selected geodata database"));
    assert!(Arc::ptr_eq(&plane.current(), &baseline));
}

#[tokio::test]
async fn geodata_manual_update_rejects_missing_source() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let baseline = plane.current();
    for database in [
        crate::runtime::ControlGeodataDatabase::Country,
        crate::runtime::ControlGeodataDatabase::Asn,
    ] {
        let error = plane.update_geodata(database).await.unwrap_err();
        assert!(error.to_string().contains("source is not configured"));
    }
    assert!(Arc::ptr_eq(&plane.current(), &baseline));
}
