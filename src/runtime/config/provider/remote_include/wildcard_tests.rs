use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Fixture {
    root: PathBuf,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[tokio::test]
async fn refreshing_shared_remote_named_sections_preserves_local_definitions() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let updated = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server = tokio::spawn({
        let updated = updated.clone();
        let requests = requests.clone();
        async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    let length = socket.read(&mut buffer).await.unwrap();
                    assert!(length > 0 && request.len() + length <= 8192);
                    request.extend_from_slice(&buffer[..length]);
                }
                assert!(request.starts_with(b"GET /shared.conf HTTP/1.1\r\n"));
                requests.fetch_add(1, Ordering::SeqCst);
                let (host, mtu) = if updated.load(Ordering::SeqCst) {
                    ("new.example.test", 1420)
                } else {
                    ("old.example.test", 1280)
                };
                let body = format!(
                    "[Ruleset Remote]\nDOMAIN,{host}\n\
                     [WireGuard Remote]\nmtu={mtu}\n\
                     [Tailscale Remote]\nmtu={mtu}\n\
                     [Proxy]\nIgnored=direct\n"
                );
                socket.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        }
    });
    let root =
        std::env::temp_dir().join(format!("spike-shared-remote-{:x}", rand::random::<u64>()));
    std::fs::create_dir(&root).unwrap();
    let fixture = Fixture { root, server };
    let path = fixture.root.join("root.conf");
    let cache = fixture.root.join("cache");
    let url = format!("http://{address}/shared.conf");
    let local = "[Ruleset Local]\nDOMAIN,local.example.test\n\
                 [WireGuard Local]\nmtu=1200\n[Tailscale Local]\nmtu=1200\n";
    let source = format!(
        "{local}[Ruleset *]\n#!include {url}\n\
        [WireGuard *]\n#!include {url}\n[Tailscale *]\n#!include {url}\n\
        [Rule]\nRULE-SET,Remote,DIRECT\nFINAL,DIRECT\n"
    );
    std::fs::write(&path, &source).unwrap();
    let policy = remote_cache::RemoteFetchPolicy::default();
    let mut previous_requests = 0;
    for (cache_only, force_refresh, expected_host, expected_mtu) in [
        (false, false, "old.example.test", "1280"),
        (true, false, "old.example.test", "1280"),
        (false, true, "new.example.test", "1420"),
    ] {
        if force_refresh {
            updated.store(true, Ordering::SeqCst);
        }
        let loaded = tokio::time::timeout(
            Duration::from_secs(3),
            load_profile_documents(
                &path,
                &ParseOptions::default(),
                RemoteLoadOptions {
                    cache_only,
                    retain_documents: true,
                    force_refresh,
                    ..RemoteLoadOptions::new(&cache, &policy)
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            assert_eq!(
                crate::profile::profile_named_section_names(&loaded.profile, section).unwrap(),
                ["Local", "Remote"]
            );
        }
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            for name in ["Local", "Remote"] {
                let projected = crate::profile::profile_section_view_source(
                    &loaded.profile,
                    section,
                    Some(name),
                    None,
                )
                .unwrap();
                let expected = match (section, name) {
                    ("Ruleset", "Local") => "DOMAIN,local.example.test".to_owned(),
                    ("Ruleset", _) => format!("DOMAIN,{expected_host}"),
                    (_, "Local") => "mtu=1200".to_owned(),
                    _ => format!("mtu={expected_mtu}"),
                };
                assert_eq!(projected, format!("[{section} {name}]\n{expected}\n"));
            }
        }
        assert!(loaded.profile.sections_named("Proxy").next().is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let current_requests = requests.load(Ordering::SeqCst);
        if cache_only {
            assert_eq!(current_requests, previous_requests);
        } else {
            assert!(current_requests > previous_requests);
        }
        previous_requests = current_requests;
    }
}

#[tokio::test]
async fn wildcard_remote_discovery_cache_refresh_and_conflicts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let updated = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let server = tokio::spawn({
        let updated = updated.clone();
        let requests = requests.clone();
        async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let n = socket.read(&mut request).await.unwrap();
                let request = std::str::from_utf8(&request[..n]).unwrap();
                let path = request.split_whitespace().nth(1).unwrap();
                requests.lock().unwrap().push(path.to_owned());
                let body = match path {
                    "/shared.conf" => "[Ruleset Alpha]\n#!include leaf.conf\n\
                        [Ruleset Beta]\nDOMAIN,beta.example.test\n\
                        [General]\n#!include unused.conf\n"
                        .to_owned(),
                    "/leaf.conf" => format!(
                        "[Ruleset Alpha]\nDOMAIN,{}.example.test\n\
                         [Ruleset Unused]\n#!include unused.conf\n",
                        if updated.load(Ordering::SeqCst) {
                            "new"
                        } else {
                            "old"
                        }
                    ),
                    _ => panic!("unexpected remote include"),
                };
                socket.write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        }
    });
    let root =
        std::env::temp_dir().join(format!("spike-remote-wildcard-{:x}", rand::random::<u64>()));
    std::fs::create_dir(&root).unwrap();
    let f = Fixture { root, server };
    let path = f.root.join("root.conf");
    let cache = f.root.join("cache");
    let url = format!("http://{address}/shared.conf");
    let leaf_url = format!("http://{address}/leaf.conf");
    let source =
        format!("[Ruleset *]\n#!include {url}\n[Rule]\nRULE-SET,Alpha,DIRECT\nFINAL,DIRECT\n");
    std::fs::write(&path, &source).unwrap();
    let policy = remote_cache::RemoteFetchPolicy::default();
    for (cache_only, force_refresh, expected) in [
        (false, false, "old.example.test"),
        (true, false, "old.example.test"),
        (false, true, "new.example.test"),
    ] {
        if force_refresh {
            updated.store(true, Ordering::SeqCst);
        }
        let loaded = tokio::time::timeout(
            Duration::from_secs(3),
            load_profile_documents(
                &path,
                &ParseOptions::default(),
                RemoteLoadOptions {
                    cache_only,
                    retain_documents: true,
                    force_refresh,
                    ..RemoteLoadOptions::new(&cache, &policy)
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            crate::profile::profile_named_section_names(&loaded.profile, "Ruleset").unwrap(),
            ["Alpha", "Beta"]
        );
        assert_eq!(loaded.remote_resources.len(), 2);
        assert!(loaded.remote_documents[&url].contains_section("Ruleset", Some("Alpha")));
        assert!(loaded.remote_documents[&url].contains_section("Ruleset", Some("Beta")));
        assert!(loaded.remote_documents[&leaf_url].contains_section("Ruleset", Some("Alpha")));
        assert!(!loaded.remote_documents[&leaf_url].contains_section("Ruleset", Some("Unused")));
        let report = crate::profile::expand_profile_rules(
            &loaded.profile,
            &crate::profile::ExpandOptions {
                base_dir: f.root.clone(),
                ..Default::default()
            },
        );
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert!(
            report
                .rules
                .iter()
                .any(|rule| rule.rule.value.as_deref() == Some(expected))
        );
        assert_eq!(
            requests.lock().unwrap().len(),
            if force_refresh { 4 } else { 2 }
        );
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    std::fs::write(
        &path,
        format!("{source}[Ruleset Alpha]\nDOMAIN,local.example.test\n"),
    )
    .unwrap();
    let error = load_profile_documents(
        &path,
        &ParseOptions::default(),
        RemoteLoadOptions {
            cache_only: true,
            cache_writes: false,
            retain_documents: true,
            ..RemoteLoadOptions::new(&cache, &policy)
        },
    )
    .await
    .err()
    .unwrap();
    assert!(format!("{error:#}").contains("duplicate wildcard-imported section"));
    assert_eq!(requests.lock().unwrap().len(), 4);
}
