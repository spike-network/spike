#[cfg(unix)]
use super::*;

#[cfg(unix)]
#[test]
fn editor_protocol_total_deadline_includes_source_loading() {
    use tokio::io::AsyncReadExt;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let before = std::fs::read(&fixture.edited).unwrap();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = crate::profile::parse_proxy_definition(&format!(
            "http,127.0.0.1,{},test-url=http://probe.example.test/check,test-timeout=10",
            endpoint.local_addr().unwrap().port()
        ))
        .unwrap();
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        drop(lease);
        let mut session = EditorDraftTestSession::unprepared(storage);
        let cancellation = tokio_util::sync::CancellationToken::new();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            started.send(()).unwrap();
            resume.recv().unwrap();
        });
        ready.await.unwrap();
        let (requested, mut observed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            requested.send(()).unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        tokio::time::pause();
        let editor_control = EditorControl::new(&plane);
        let mut running = Box::pin(session.test_protocol_from_source(
            &editor_control,
            EditorDraftTestSource {
                path: &fixture.edited,
                expected_binding: None,
                expected_revision: 7,
            },
            &definition,
            std::time::Duration::from_secs(5),
            &cancellation,
        ));
        assert!(futures_util::poll!(running.as_mut()).is_pending());
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        release.send(()).unwrap();
        // Keep the paused clock fixed while real filesystem work finishes.
        // Otherwise Tokio's idle auto-advance could expire the whole test.
        let wall_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            assert!(futures_util::poll!(running.as_mut()).is_pending());
            if observed.try_recv().is_ok() {
                break;
            }
            assert!(std::time::Instant::now() < wall_deadline);
            tokio::task::yield_now().await;
        }
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        tokio::time::resume();
        let error = running.await.unwrap_err();
        assert!(error.to_string().contains("Editor test timed out"));
        assert!(!root.exists());
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
        blocker.await.unwrap();
        server.await.unwrap();
    });
}

#[cfg(unix)]
#[tokio::test]
async fn editor_protocol_from_source_rejects_invalid_budgets_without_consuming_session() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let definition = crate::profile::parse_proxy_definition(&format!(
        "http,127.0.0.1,{},test-url=http://probe.example.test/check",
        endpoint.local_addr().unwrap().port()
    ))
    .unwrap();
    let storage = draft_storage(&fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .state_dir
        .parent()
        .unwrap()
        .to_path_buf();
    drop(lease);
    let mut session = EditorDraftTestSession::unprepared(storage);
    let cancellation = tokio_util::sync::CancellationToken::new();
    for timeout in [
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(61),
    ] {
        let error = session
            .test_protocol_from_source(
                &EditorControl::new(&plane),
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: 7,
                },
                &definition,
                timeout,
                &cancellation,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timeout must be"));
        assert!(root.exists());
    }
    let server = tokio::spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        for _ in 0..2 {
            session_request(&mut stream).await;
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
        }
    });
    let result = session
        .test_protocol_from_source(
            &EditorControl::new(&plane),
            EditorDraftTestSource {
                path: &fixture.edited,
                expected_binding: None,
                expected_revision: 7,
            },
            &definition,
            std::time::Duration::from_secs(5),
            &cancellation,
        )
        .await
        .unwrap();
    assert!(result.ok);
    assert!(!root.exists());
    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_protocol_probe_reuses_two_head_rounds_and_isolates_udp_failure() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let definition = format!(
        "http,127.0.0.1,{},username=mock-user,password=mock-secret,test-url=http://probe.example.test/check,test-udp=udp.example.test@127.0.0.1",
        endpoint.local_addr().unwrap().port()
    );
    let (mut session, root) = prepared_protocol_session(&fixture, &plane, &definition).await;
    let before = std::fs::read(&fixture.edited).unwrap();
    let active = plane.state.load_full();
    let active_before = active.engine.group_runtime_state().await;
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        for _ in 0..2 {
            let request = session_request_text(&mut stream).await;
            assert!(request.starts_with("HEAD http://probe.example.test/check HTTP/1.1\r\n"));
            assert!(request.contains("Proxy-Authorization: Basic bW9jay11c2VyOm1vY2stc2VjcmV0\r\n"));
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nSet-Cookie: mock-secret\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
        }
    });
    let cancellation = tokio_util::sync::CancellationToken::new();
    let editor_control = EditorControl::new(&plane);
    let running = session.run_protocol(
        &editor_control,
        std::time::Duration::from_secs(3),
        &cancellation,
    );
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&running);
    let result = running.await.unwrap();
    assert!(result.ok);
    assert!(result.latency_ms.is_some());
    assert!(result.error.is_none());
    assert!(!result.udp.as_ref().unwrap().ok);
    assert_eq!(
        result.udp.as_ref().unwrap().error.as_deref(),
        Some("Editor UDP probe failed")
    );
    assert!(!format!("{result:?}").contains("mock-secret"));
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("probe.example.test")
    );
    assert!(!root.exists());
    assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
    assert_eq!(active.engine.group_runtime_state().await, active_before);
    workers.join_next().await.unwrap().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_protocol_probe_retires_stalled_rounds_on_cancel_timeout_stop_or_fallback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for mode in 0..4 {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let definition = format!(
            "http,127.0.0.1,{},test-url=http://probe.example.test/check",
            endpoint.local_addr().unwrap().port()
        );
        let (mut session, root) = prepared_protocol_session(&fixture, &plane, &definition).await;
        let (started, receiving) = tokio::sync::oneshot::channel();
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            if mode != 1 {
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
            session_request(&mut stream).await;
            }
            started.send(()).unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        let cancelling = async {
            receiving.await.unwrap();
            match mode {
                0 => cancellation.cancel(),
                2 => plane.stop_token.cancel(),
                _ => {}
            }
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let editor_control = EditorControl::new(&plane);
            tokio::join!(
                session.run_protocol(
                    &editor_control,
                    std::time::Duration::from_secs(if mode == 3 { 10 } else { 1 }),
                    &cancellation
                ),
                cancelling
            )
        })
        .await
        .unwrap();
        if mode == 3 {
            assert!(result.unwrap().ok);
        } else {
            assert!(result.unwrap_err().to_string().contains(match mode {
                0 => "cancelled",
                2 => "stopping",
                _ => "timed out",
            }));
        }
        assert!(!root.exists());
        workers.join_next().await.unwrap().unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_protocol_probe_returns_safe_failure_after_cleanup() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let (mut session, root) = prepared_protocol_session(&fixture, &plane, "reject").await;
    let result = session
        .run_protocol(
            &EditorControl::new(&plane),
            std::time::Duration::from_secs(3),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(!result.ok);
    assert_eq!(result.error.as_deref(), Some("Editor policy probe failed"));
    assert!(result.udp.is_none());
    assert!(!root.exists());
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn editor_protocol_probe_authenticates_unsaved_ssh_and_retires_the_connection() {
    use base64::Engine;
    use russh::keys::{PrivateKey, PublicKeyBase64};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _clock = spike_transport::test_clock::hold_paused_clock();

    struct Server {
        channels: Vec<russh::Channel<russh::server::Msg>>,
        requests: std::collections::HashMap<russh::ChannelId, Vec<u8>>,
        authentications: Arc<AtomicUsize>,
        heads: Arc<AtomicUsize>,
        client_key: Option<russh::keys::PublicKey>,
    }

    impl russh::server::Handler for Server {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            self.authentications.fetch_add(1, Ordering::SeqCst);
            assert_eq!(user, "mock-user");
            assert!(self.client_key.is_none());
            Ok(if password == "mock-draft-pass" {
                russh::server::Auth::Accept
            } else {
                russh::server::Auth::reject()
            })
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: russh::server::VerifiedPublicKey<'_>,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            self.authentications.fetch_add(1, Ordering::SeqCst);
            assert_eq!(user, "mock-user");
            Ok(if self.client_key.as_ref() == Some(key.public_key) {
                russh::server::Auth::Accept
            } else {
                russh::server::Auth::reject()
            })
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            host: &str,
            port: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            assert_eq!((host, port), ("probe.example.test", 80));
            self.channels.push(channel);
            reply.accept().await;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            let request = self.requests.entry(channel).or_default();
            request.extend_from_slice(data);
            assert!(request.len() <= 8192);
            while let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                assert!(request.starts_with(b"HEAD /check HTTP/1.1\r\n"));
                request.drain(..end + 4);
                self.heads.fetch_add(1, Ordering::SeqCst);
                session.data(channel, b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n".to_vec())?;
            }
            Ok(())
        }
    }

    for (private_key, accepted, encrypted) in [
        (false, true, false),
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let fixture = Fixture::new();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saved_endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let fingerprint = format!(
            "{} {}",
            key.algorithm().as_str(),
            key.public_key().public_key_base64()
        );
        let saved_key =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let draft_key =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let encode_key = |key: &PrivateKey| {
            base64::engine::general_purpose::STANDARD.encode(
                key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
                    .unwrap()
                    .as_bytes(),
            )
        };
        let draft_encoded = if encrypted {
            encode_key(
                &draft_key
                    .encrypt(&mut rand::rng(), "mock-key-pass")
                    .unwrap(),
            )
        } else {
            encode_key(&draft_key)
        };
        let key_path = fixture.root.join("Keys.conf");
        let key_source = format!(
            "[Keystore]\nMockKey = type=openssh-private-key,base64={}\n",
            encode_key(&saved_key)
        );
        std::fs::write(&key_path, &key_source).unwrap();
        let saved_auth = if private_key {
            "private-key=MockKey"
        } else {
            "password=mock-saved-pass"
        };
        let source = format!(
            "[Proxy]\nDraft = ssh,127.0.0.1,{},username=mock-user,{saved_auth},server-fingerprint={fingerprint}\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,Draft\n",
            saved_endpoint.local_addr().unwrap().port()
        );
        std::fs::write(&fixture.edited, &source).unwrap();
        let plane = fixture.plane().await;
        let active = plane.state.load_full();
        let active_groups = active.engine.group_runtime_state().await;
        let auth = if private_key {
            "private-key=MockKey"
        } else if accepted {
            "password=mock-draft-pass"
        } else {
            "password=mock-wrong-pass"
        };
        let definition = format!(
            "ssh,127.0.0.1,{},username=mock-user,{auth},server-fingerprint={fingerprint},test-url=http://probe.example.test/check",
            endpoint.local_addr().unwrap().port()
        );
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let dependencies = EditorDraftDependencies {
            named_tunnel: None,
            keystore: (private_key && accepted).then(|| {
                crate::section::preview::EditorKeystoreDraft {
                    steps: Vec::new(),
                    expected_binding: inputs.source_binding().into(),
                    sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                        path: key_path.clone(),
                        original: key_source.clone(),
                        mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                            line: 2,
                            expected_raw_line: key_source
                                .split_inclusive('\n')
                                .nth(1)
                                .unwrap()
                                .into(),
                            definition: crate::profile::parse_keystore_definition(&format!(
                                "type=openssh-private-key,base64={draft_encoded}{}",
                                if encrypted {
                                    ",password=mock-key-pass"
                                } else {
                                    ""
                                }
                            ))
                            .unwrap(),
                        }],
                    }],
                }
            }),
        };
        let storage = draft_storage(&fixture);
        let root = storage
            .lease()
            .unwrap()
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let mut draft = EditorDraftTestSession::unprepared(storage);
        let authentications = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(AtomicUsize::new(0));
        let handler = Server {
            channels: Vec::new(),
            requests: Default::default(),
            authentications: Arc::clone(&authentications),
            heads: Arc::clone(&heads),
            client_key: private_key.then(|| draft_key.public_key().clone()),
        };
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            preferred: russh::Preferred {
                cipher: std::borrow::Cow::Borrowed(&[russh::cipher::AES_128_GCM]),
                ..Default::default()
            },
            auth_rejection_time: std::time::Duration::ZERO,
            ..Default::default()
        });
        let mut server = tokio::spawn(async move {
            let (stream, _) = endpoint.accept().await.unwrap();
            russh::server::run_stream(config, stream, handler)
                .await
                .unwrap()
                .await
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        let definition = crate::profile::parse_proxy_definition(&definition).unwrap();
        let editor_control = EditorControl::new(&plane);
        let result = tokio::select! {
            result = draft.test_protocol_from_source_until(
                &editor_control,
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: Some(inputs.source_binding()),
                    expected_revision: 7,
                },
                &definition,
                dependencies,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                &cancellation,
            ) => result.unwrap(),
            connection = saved_endpoint.accept() => panic!("saved SSH endpoint was used: {connection:?}"),
        };
        assert_eq!(
            result.ok,
            accepted,
            "{result:?}; authentication attempts={}, HTTP rounds={}",
            authentications.load(Ordering::SeqCst),
            heads.load(Ordering::SeqCst)
        );
        assert!(result.latency_ms.is_some());
        assert_eq!(heads.load(Ordering::SeqCst), if accepted { 2 } else { 0 });
        assert!(authentications.load(Ordering::SeqCst) > 0);
        if !accepted {
            assert_eq!(result.error.as_deref(), Some("Editor policy probe failed"));
        }
        let summary = serde_json::to_string(&result).unwrap();
        assert!(!summary.contains("mock-") && !summary.contains("probe.example.test"));
        assert!(!summary.contains(&encode_key(&saved_key)));
        assert!(!summary.contains(&encode_key(&draft_key)));
        assert!(!summary.contains(&draft_encoded));
        assert!(!root.exists());
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_source);
        assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
        assert_eq!(active.engine.group_runtime_state().await, active_groups);
        match tokio::time::timeout(std::time::Duration::from_secs(3), &mut server).await {
            Ok(joined) => {
                let _ = joined.unwrap();
            }
            Err(_) => {
                server.abort();
                let _ = server.await;
                panic!("editor SSH connection did not retire");
            }
        }
    }
}

#[cfg(all(unix, feature = "interop-ssh"))]
#[tokio::test(start_paused = true)]
#[ignore = "requires an explicitly configured local OpenSSH 10.3p1 server binary and account"]
async fn editor_ssh_encrypted_draft_interoperates_with_local_openssh() {
    use base64::Engine;
    use russh::keys::{PrivateKey, PublicKeyBase64};
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    let binary = std::env::var("SPIKE_EDITOR_SSHD").expect("set SPIKE_EDITOR_SSHD");
    let user = std::env::var("SPIKE_EDITOR_SSH_USER").expect("set SPIKE_EDITOR_SSH_USER");
    let version = std::process::Command::new(&binary)
        .arg("-V")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&version.stderr).contains("OpenSSH_10.3p1"));
    for algorithm in [
        russh::keys::Algorithm::Ed25519,
        russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
        },
        russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::ssh_key::EcdsaCurve::NistP384,
        },
        russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::ssh_key::EcdsaCurve::NistP521,
        },
        russh::keys::Algorithm::Rsa { hash: None },
    ] {
        // Keep each round's deadlines fixed while the real daemon works.
        let _clock = spike_transport::test_clock::hold_paused_clock();
        let fixture = Fixture::new();
        let host = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let client = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
        let host_path = fixture.root.join("host-key");
        let authorized = fixture.root.join("authorized_keys");
        std::fs::write(
            &host_path,
            host.to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        std::fs::set_permissions(&host_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&authorized, client.public_key().to_openssh().unwrap()).unwrap();
        let pin = format!(
            "{} {}",
            host.algorithm().as_str(),
            host.public_key().public_key_base64()
        );
        let encrypted = client.encrypt(&mut rand::rng(), "mock-key-pass").unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(
            encrypted
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        );
        let reservation = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let saved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut daemon = tokio::process::Command::new(&binary)
            .args(["-D", "-e", "-f", "/dev/null", "-h"])
            .arg(&host_path)
            .args([
                "-p",
                &ssh_port.to_string(),
                "-o",
                "ListenAddress=127.0.0.1",
                "-o",
                "UsePAM=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "StrictModes=no",
                "-o",
                "AllowTcpForwarding=local",
                "-o",
                "PermitTTY=no",
                "-o",
                "MaxSessions=0",
            ])
            .arg("-o")
            .arg(format!("AllowUsers={user}"))
            .arg("-o")
            .arg(format!("AuthorizedKeysFile={}", authorized.display()))
            .arg("-o")
            .arg(format!("PermitOpen={origin_address}"))
            .arg("-o")
            .arg(format!(
                "PidFile={}",
                fixture.root.join("sshd.pid").display()
            ))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        // `-e` logs to stderr, and the daemon reports its bound socket there
        // before it accepts connections.
        let mut log = tokio::io::BufReader::new(daemon.stderr.take().unwrap()).lines();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let line = log
                    .next_line()
                    .await
                    .unwrap()
                    .expect("reference sshd exited before readiness");
                if line.starts_with("Server listening on 127.0.0.1 port ") {
                    break;
                }
            }
        })
        .await
        .unwrap();
        tokio::spawn(async move { while let Ok(Some(_)) = log.next_line().await {} });
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ssh_port))
            .await
            .unwrap();
        let mut banner = [0; 128];
        let count = stream.read(&mut banner).await.unwrap();
        assert!(banner[..count].starts_with(b"SSH-2.0-OpenSSH_10.3"));
        drop(stream);
        let key_path = fixture.root.join("Keys.conf");
        let saved_key =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let saved_encoded = base64::engine::general_purpose::STANDARD.encode(
            saved_key
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        );
        let key_source =
            format!("[Keystore]\nMockKey = type=openssh-private-key,base64={saved_encoded}\n");
        std::fs::write(&key_path, &key_source).unwrap();
        let source = format!(
            "[Proxy]\nDraft = ssh,127.0.0.1,{},username={user},private-key=MockKey,server-fingerprint={pin}\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n",
            saved.local_addr().unwrap().port()
        );
        std::fs::write(&fixture.edited, &source).unwrap();
        let plane = fixture.plane().await;
        let active = plane.state.load_full();
        let groups = active.engine.group_runtime_state().await;
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(&fixture.edited, None, 7)
            .await
            .unwrap();
        let dependencies = EditorDraftDependencies {
            named_tunnel: None,
            keystore: Some(crate::section::preview::EditorKeystoreDraft {
                steps: Vec::new(),
                expected_binding: inputs.source_binding().into(),
                sources: vec![crate::section::preview::EditorKeystoreDraftSource {
                    path: key_path.clone(),
                    original: key_source.clone(),
                    mutations: vec![crate::profile::KeystoreProfileMutation::Update {
                        line: 2,
                        expected_raw_line: key_source.split_inclusive('\n').nth(1).unwrap().into(),
                        definition: crate::profile::parse_keystore_definition(&format!(
                            "type=openssh-private-key,base64={encoded},password=mock-key-pass"
                        ))
                        .unwrap(),
                    }],
                }],
            }),
        };
        let storage = draft_storage(&fixture);
        let root = storage
            .lease()
            .unwrap()
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let mut session = EditorDraftTestSession::unprepared(storage);
        let definition = crate::profile::parse_proxy_definition(&format!("ssh,127.0.0.1,{ssh_port},username={user},private-key=MockKey,server-fingerprint={pin},test-url=http://{origin_address}/check")).unwrap();
        let mut origin_worker = tokio::task::JoinSet::new();
        origin_worker.spawn(async move {
        let (mut stream, _) = origin.accept().await.unwrap();
        for _ in 0..2 {
            assert!(
                session_request_text(&mut stream)
                    .await
                    .starts_with("HEAD /check ")
            );
            stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
        }
        assert_eq!(
            stream.read(&mut [0]).await.unwrap(),
            0,
            "draft channel did not retire"
        );
    });
        let cancellation = tokio_util::sync::CancellationToken::new();
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::select! {
            result = async {
                session.test_protocol_from_source_until(
                    &EditorControl::new(&plane), EditorDraftTestSource { path: &fixture.edited, expected_binding: Some(inputs.source_binding()), expected_revision: 7 },
                    &definition, dependencies, tokio::time::Instant::now() + std::time::Duration::from_secs(5), &cancellation,
                ).await
            } => result,
            connection = saved.accept() => panic!("saved SSH endpoint was used: {connection:?}"),
        }
    }).await.unwrap();
        let result = result.unwrap();
        assert!(
            result.ok && result.latency_ms.is_some(),
            "{algorithm:?}: {result:?}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), origin_worker.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let summary = serde_json::to_string(&result).unwrap();
        assert!(!summary.contains(&encoded) && !summary.contains("mock-key-pass"));
        assert!(!root.exists());
        assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key_source);
        assert!(Arc::ptr_eq(&plane.state.load_full(), &active));
        assert_eq!(active.engine.group_runtime_state().await, groups);
        daemon.kill().await.unwrap();
        daemon.wait().await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_protocol_probe_uses_native_wireguard_without_an_http_fallback() {
    let fixture = Fixture::new();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = format!(
        "[General]\nproxy-test-url=http://{}/check\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint={})\n[Rule]\nFINAL,DIRECT\n",
        http.local_addr().unwrap(),
        peer.local_addr().unwrap()
    );
    std::fs::write(&fixture.edited, &source).unwrap();
    let plane = fixture.plane().await;
    let (mut session, root) =
        prepared_protocol_session(&fixture, &plane, "wireguard,section-name=mock-tunnel").await;
    let cancellation = tokio_util::sync::CancellationToken::new();
    let observing = async {
        let mut packet = [0; 2048];
        tokio::select! {
            datagram = peer.recv_from(&mut packet) => {
                let (length, _) = datagram.unwrap();
                assert!(length >= 148);
                assert_eq!(&packet[..4], &[1, 0, 0, 0]);
                cancellation.cancel();
            },
            accepted = http.accept() => panic!("native WireGuard unexpectedly used HTTP: {accepted:?}"),
        }
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let editor_control = EditorControl::new(&plane);
        tokio::join!(
            session.run_protocol(
                &editor_control,
                std::time::Duration::from_secs(5),
                &cancellation
            ),
            observing
        )
    })
    .await
    .unwrap();
    assert!(result.unwrap_err().to_string().contains("cancelled"));
    assert!(!root.exists());
    assert_eq!(std::fs::read_to_string(&fixture.edited).unwrap(), source);
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_uses_live_or_source_saved_decisions_without_display_samples_or_writes() {
    use tokio::io::AsyncWriteExt;
    for active in [false, true] {
        let fixture = Fixture::new();
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/check", endpoint.local_addr().unwrap());
        let source = format!(
            "[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nManual = select,A,B\nAuto = url-test,A,B,url={url},interval=600\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&fixture.active, &source).unwrap();
        std::fs::write(&fixture.edited, &source).unwrap();
        let path = if active {
            &fixture.active
        } else {
            &fixture.edited
        };
        let stop = tokio_util::sync::CancellationToken::new();
        let server_stop = stop.clone();
        let mut servers = tokio::task::JoinSet::new();
        servers.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    _ = server_stop.cancelled() => break,
                    accepted = endpoint.accept() => accepted.unwrap().0,
                };
                connections.spawn(async move {
                    let mut stream = stream;
                    session_request(&mut stream).await;
                    stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                });
            }
            while let Some(result) = connections.join_next().await { result.unwrap(); }
        });
        let plane = fixture.plane().await;
        let runtime = plane.state.load_full();
        runtime
            .engine
            .select_member("Manual", if active { "B" } else { "A" })
            .await
            .unwrap();
        runtime
            .engine
            .test_group("Auto", None, Some(Arc::clone(&runtime.dns)))
            .await
            .unwrap();
        let auto = runtime.engine.table().find_group("Auto").unwrap();
        assert!(!runtime.engine.group_probe_snapshots(auto).await.is_empty());
        let selection =
            crate::runtime::state::SelectionStore::open(path, &fixture.directories.state_dir).await;
        selection
            .replace(std::collections::BTreeMap::from([(
                "Manual".into(),
                if active { "A".into() } else { "B".into() },
            )]))
            .await
            .unwrap();
        let health =
            crate::runtime::state::GroupRuntimeStore::open(path, &fixture.directories.state_dir)
                .await;
        let mut saved = runtime.engine.group_runtime_state().await;
        if !active {
            let member = saved
                .groups
                .iter_mut()
                .find(|group| group.name == "Auto")
                .unwrap()
                .members
                .iter_mut()
                .find(|member| member.name == "A")
                .unwrap();
            member.rtt_ms = Some(137);
            member.last_probe_latency_ms = Some(137);
        }
        health.replace(saved).await.unwrap();
        let saved_before =
            crate::runtime::state::GroupRuntimeStore::open(path, &fixture.directories.state_dir)
                .await
                .snapshot()
                .await;
        let selection_path = std::fs::read_dir(fixture.directories.state_dir.join("selections"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let health_path = std::fs::read_dir(fixture.directories.state_dir.join("group-runtime"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let selection_bytes = std::fs::read(&selection_path).unwrap();
        let health_bytes = std::fs::read(&health_path).unwrap();
        let active_before = runtime.engine.group_runtime_state().await;
        let mut storage = draft_storage(&fixture);
        let inputs = EditorControl::new(&plane)
            .read_editor_test_inputs(path, None, 7)
            .await
            .unwrap();
        let draft = EditorControl::new(&plane)
            .build_editor_draft_configuration(
                inputs,
                &crate::profile::parse_proxy_definition(
                    "http,mock.example.test,8080,underlying-proxy=Manual",
                )
                .unwrap(),
                storage.lease().unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            draft
                .snapshot
                .engine
                .current_selection("Manual")
                .await
                .as_deref(),
            Some("B")
        );
        let copied = draft.snapshot.engine.group_runtime_state().await;
        let expected = if active {
            &active_before
        } else {
            &saved_before
        };
        let rtt = |state: &crate::runtime::state::PersistedGroupRuntimeState| {
            state
                .groups
                .iter()
                .find(|group| group.name == "Auto")
                .unwrap()
                .members
                .iter()
                .find(|member| member.name == "A")
                .unwrap()
                .rtt_ms
        };
        assert_eq!(rtt(&copied), rtt(expected));
        assert!(
            draft
                .snapshot
                .engine
                .group_probe_snapshots(draft.snapshot.engine.table().find_group("Auto").unwrap())
                .await
                .is_empty()
        );
        draft
            .snapshot
            .engine
            .select_member("Manual", "A")
            .await
            .unwrap();
        assert_eq!(
            runtime.engine.current_selection("Manual").await.as_deref(),
            Some(if active { "B" } else { "A" })
        );
        assert_eq!(
            rtt(&runtime.engine.group_runtime_state().await),
            rtt(&active_before)
        );
        assert_eq!(
            crate::runtime::state::SelectionStore::open(path, &fixture.directories.state_dir)
                .await
                .snapshot()
                .await,
            selection.snapshot().await
        );
        assert_eq!(
            crate::runtime::state::GroupRuntimeStore::open(path, &fixture.directories.state_dir)
                .await
                .snapshot()
                .await,
            saved_before
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), source);
        assert_eq!(std::fs::read(&selection_path).unwrap(), selection_bytes);
        assert_eq!(std::fs::read(&health_path).unwrap(), health_bytes);
        draft
            .snapshot
            .dns
            .retire_proxy_editor_context(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        drop(draft);
        storage.cleanup().unwrap();
        stop.cancel();
        servers.join_next().await.unwrap().unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_draft_rejects_corrupt_saved_decisions_without_rewriting_them() {
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let selection = crate::runtime::state::SelectionStore::open(
        &fixture.edited,
        &fixture.directories.state_dir,
    )
    .await;
    selection
        .replace(std::collections::BTreeMap::from([(
            "Missing".into(),
            "DIRECT".into(),
        )]))
        .await
        .unwrap();
    let path = std::fs::read_dir(fixture.directories.state_dir.join("selections"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::write(&path, "{mock-secret}").unwrap();
    let mut storage = draft_storage(&fixture);
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let error = EditorControl::new(&plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            storage.lease().unwrap(),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("saved decisions are unavailable"));
    assert!(!error.contains("mock-secret"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{mock-secret}");
    storage.cleanup().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_preparation_builds_an_unsaved_target_and_runs_the_owned_session() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let storage = draft_storage(&fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .state_dir
        .parent()
        .unwrap()
        .to_path_buf();
    drop(lease);
    let before = std::fs::read(&fixture.edited).unwrap();
    let mut session = EditorDraftTestSession::unprepared(storage);
    let definition = crate::profile::parse_proxy_definition("direct").unwrap();
    let cancellation = tokio_util::sync::CancellationToken::new();
    for invalid in [
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(61),
    ] {
        assert!(
            session
                .prepare_from_source(
                    &EditorControl::new(&plane),
                    EditorDraftTestSource {
                        path: &fixture.edited,
                        expected_binding: None,
                        expected_revision: 7
                    },
                    &definition,
                    invalid,
                    &cancellation,
                )
                .await
                .is_err()
        );
    }
    session
        .prepare_from_source(
            &EditorControl::new(&plane),
            EditorDraftTestSource {
                path: &fixture.edited,
                expected_binding: None,
                expected_revision: 7,
            },
            &definition,
            std::time::Duration::from_secs(3),
            &cancellation,
        )
        .await
        .unwrap();
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", endpoint.local_addr().unwrap());
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        session_request(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    assert_eq!(
        session
            .run_http(
                &EditorControl::new(&plane),
                &url,
                std::time::Duration::from_secs(3),
                &cancellation
            )
            .await
            .unwrap()
            .status,
        204
    );
    assert!(!root.exists());
    assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
    workers.join_next().await.unwrap().unwrap();
}

#[cfg(unix)]
#[test]
fn editor_preparation_bounds_cancelled_or_dropped_source_loading_and_retains_cleanup() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        for mode in 0..5 {
            let fixture = Fixture::new();
            let plane = fixture.plane().await;
            let storage = draft_storage(&fixture);
            let lease = storage.lease().unwrap();
            let root = lease
                .directories()
                .state_dir
                .parent()
                .unwrap()
                .to_path_buf();
            let held = if mode == 4 {
                Some(lease)
            } else {
                drop(lease);
                None
            };
            let mut session = EditorDraftTestSession::unprepared(storage);
            let definition = crate::profile::parse_proxy_definition("direct").unwrap();
            let cancellation = tokio_util::sync::CancellationToken::new();
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, resume) = std::sync::mpsc::channel();
            // Hold the only blocking worker so initial CacheRead cannot
            // finish. Cancellation must not wait for that source reader.
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = resume.recv();
            });
            ready.await.unwrap();
            let editor_control = EditorControl::new(&plane);
            let mut preparing = Box::pin(session.prepare_from_source(
                &editor_control,
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: 7,
                },
                &definition,
                std::time::Duration::from_millis(30),
                &cancellation,
            ));
            assert!(futures_util::poll!(preparing.as_mut()).is_pending());
            match mode {
                0 | 4 => cancellation.cancel(),
                2 => plane.stop_token.cancel(),
                _ => {}
            }
            if mode == 3 {
                drop(preparing);
                assert!(root.is_dir());
            } else {
                let error =
                    tokio::time::timeout(std::time::Duration::from_secs(1), preparing.as_mut())
                        .await
                        .unwrap()
                        .unwrap_err()
                        .to_string();
                drop(preparing);
                assert!(error.contains(match mode {
                    0 => "cancelled",
                    1 => "timed out",
                    2 => "stopping",
                    _ => "still leased",
                }));
                assert_eq!(root.exists(), mode == 4);
            }
            drop(held);
            session
                .retire(std::time::Duration::from_secs(1))
                .await
                .unwrap();
            assert!(!root.exists());
            release.send(()).unwrap();
            blocker.await.unwrap();
        }
    });
}

#[cfg(unix)]
#[tokio::test]
async fn editor_preparation_failure_cleans_private_storage_without_changing_sources() {
    for stale in [false, true] {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let storage = draft_storage(&fixture);
        let lease = storage.lease().unwrap();
        let root = lease
            .directories()
            .state_dir
            .parent()
            .unwrap()
            .to_path_buf();
        drop(lease);
        let before = std::fs::read(&fixture.edited).unwrap();
        let mut session = EditorDraftTestSession::unprepared(storage);
        let definition = crate::profile::parse_proxy_definition(
            "http,mock.example.test,8080,username=mock-user,password=mock-secret,underlying-proxy=Missing"
        ).unwrap();
        let error = session
            .prepare_from_source(
                &EditorControl::new(&plane),
                EditorDraftTestSource {
                    path: &fixture.edited,
                    expected_binding: None,
                    expected_revision: if stale { 6 } else { 7 },
                },
                &definition,
                std::time::Duration::from_secs(3),
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("mock.example.test"));
        assert!(!root.exists());
        assert_eq!(std::fs::read(&fixture.edited).unwrap(), before);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_session_returns_http_result_only_after_graph_and_storage_cleanup() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let (mut session, root, graph) = owned_session(&fixture, &plane).await;
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", endpoint.local_addr().unwrap());
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        session_request(&mut stream).await;
        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nSet-Cookie: mock-secret\r\nConnection: close\r\n\r\n").await.unwrap();
    });
    let cancellation = tokio_util::sync::CancellationToken::new();
    for invalid in [
        std::time::Duration::ZERO,
        std::time::Duration::from_secs(61),
    ] {
        assert!(
            session
                .run_http(&EditorControl::new(&plane), &url, invalid, &cancellation)
                .await
                .is_err()
        );
        assert!(root.is_dir());
    }
    let result = session
        .run_http(
            &EditorControl::new(&plane),
            &url,
            std::time::Duration::from_secs(3),
            &cancellation,
        )
        .await
        .unwrap();
    assert_eq!(result.status, 204);
    assert!(result.latency_ms > 0);
    assert!(!format!("{result:?}").contains("mock-secret"));
    assert!(!root.exists());
    assert!(graph.upgrade().is_none());
    assert!(
        session
            .run_http(
                &EditorControl::new(&plane),
                &url,
                std::time::Duration::from_secs(3),
                &cancellation
            )
            .await
            .is_err()
    );
    session
        .retire(std::time::Duration::from_secs(1))
        .await
        .unwrap();
    workers.join_next().await.unwrap().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_session_cancellation_and_deadline_close_the_root_connection_before_cleanup() {
    use tokio::io::AsyncReadExt;
    for mode in 0..3 {
        let fixture = Fixture::new();
        let plane = fixture.plane().await;
        let (mut session, root, graph) = owned_session(&fixture, &plane).await;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/check?token=mock-secret",
            endpoint.local_addr().unwrap()
        );
        let (started, receiving) = tokio::sync::oneshot::channel();
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            session_request(&mut stream).await;
            started.send(()).unwrap();
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        let cancelling = async {
            receiving.await.unwrap();
            match mode {
                0 => cancellation.cancel(),
                2 => plane.stop_token.cancel(),
                _ => {}
            }
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
            let editor_control = EditorControl::new(&plane);
            tokio::join!(
                session.run_http(
                    &editor_control,
                    &url,
                    std::time::Duration::from_secs(1),
                    &cancellation
                ),
                cancelling
            )
        })
        .await
        .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains(match mode {
            0 => "cancelled",
            2 => "stopping",
            _ => "timed out",
        }));
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains(&url));
        assert!(!root.exists());
        assert!(graph.upgrade().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(2), workers.join_next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn editor_session_dropped_root_future_can_be_explicitly_retired() {
    use tokio::io::AsyncReadExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let (mut session, root, graph) = owned_session(&fixture, &plane).await;
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", endpoint.local_addr().unwrap());
    let (started, receiving) = tokio::sync::oneshot::channel();
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        session_request(&mut stream).await;
        started.send(()).unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });
    let cancellation = tokio_util::sync::CancellationToken::new();
    {
        let editor_control = EditorControl::new(&plane);
        let operation = session.run_http(
            &editor_control,
            &url,
            std::time::Duration::from_secs(3),
            &cancellation,
        );
        tokio::pin!(operation);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::select! {
                _ = receiving => {},
                result = &mut operation => panic!("root finished before cancellation: {result:?}"),
            }
        })
        .await
        .expect("root did not start");
    }
    assert!(root.is_dir());
    assert!(graph.upgrade().is_some());
    assert!(
        session
            .run_http(
                &EditorControl::new(&plane),
                &url,
                std::time::Duration::from_secs(3),
                &cancellation
            )
            .await
            .is_err()
    );
    session
        .retire(std::time::Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!root.exists());
    assert!(graph.upgrade().is_none());
    tokio::time::timeout(std::time::Duration::from_secs(2), workers.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_session_rejects_results_after_sources_change_during_the_exchange() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let (mut session, root, graph) = owned_session(&fixture, &plane).await;
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", endpoint.local_addr().unwrap());
    let (started, receiving) = tokio::sync::oneshot::channel();
    let (release, response) = tokio::sync::oneshot::channel();
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        session_request(&mut stream).await;
        started.send(()).unwrap();
        response.await.unwrap();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let changing = async {
        receiving.await.unwrap();
        std::fs::write(&fixture.edited, "[Rule]\nFINAL,DIRECT\n").unwrap();
        release.send(()).unwrap();
    };
    let cancellation = tokio_util::sync::CancellationToken::new();
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        let editor_control = EditorControl::new(&plane);
        tokio::join!(
            session.run_http(
                &editor_control,
                &url,
                std::time::Duration::from_secs(3),
                &cancellation
            ),
            changing
        )
    })
    .await
    .unwrap();
    assert!(result.is_err());
    assert!(graph.upgrade().is_none());
    assert!(!root.exists());
    workers.join_next().await.unwrap().unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn editor_session_withholds_results_while_an_output_reference_still_leases_storage() {
    use tokio::io::AsyncWriteExt;
    let fixture = Fixture::new();
    let plane = fixture.plane().await;
    let storage = draft_storage(&fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .cache_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let inputs = EditorControl::new(&plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(&plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            lease,
        )
        .await
        .unwrap();
    let held = Arc::clone(&draft.snapshot);
    let graph = Arc::downgrade(&held);
    let mut session = draft.into_test_session(storage).unwrap();
    let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/check", endpoint.local_addr().unwrap());
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let (mut stream, _) = endpoint.accept().await.unwrap();
        session_request(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let error = session
        .run_http(
            &EditorControl::new(&plane),
            &url,
            std::time::Duration::from_secs(3),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("still leased"));
    assert!(root.is_dir());
    assert!(graph.upgrade().is_some());
    drop(held);
    session
        .retire(std::time::Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!root.exists());
    assert!(graph.upgrade().is_none());
    workers.join_next().await.unwrap().unwrap();
}
