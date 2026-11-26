mod authorization_and_tasks;
mod draft_configuration;
mod editor_inputs;
mod protocol_probe_and_session;
mod publication_scenarios;
mod refresh_and_activation;
mod runtime_reload;
mod save_activation;

use super::*;
use crate::runtime::control::editor_network::EditorNetworkTracker;
use arc_swap::ArcSwap;

struct StateView<'a> {
    state: &'a ArcSwap<RuntimeSnapshot>,
    network: &'a EditorNetworkTracker,
    directories: &'a RuntimeDirectories,
}

impl EditorRuntimeView for StateView<'_> {
    fn capture_network(&self) -> Result<EditorNetworkRevision> {
        self.network.capture()
    }

    fn verify_network(&self, expected: &EditorNetworkRevision) -> Result<()> {
        self.network.verify(expected)
    }

    fn loaded_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.state.load_full()
    }

    fn directories(&self) -> &RuntimeDirectories {
        self.directories
    }
}

impl EditorTestInputs {
    async fn load_from(
        state: &ArcSwap<RuntimeSnapshot>,
        network: &EditorNetworkTracker,
        directories: &RuntimeDirectories,
        path: &Path,
        expected_binding: Option<&str>,
        expected_revision: u64,
    ) -> Result<Self> {
        let view = StateView {
            state,
            network,
            directories,
        };
        Self::load(&view, path, expected_binding, expected_revision).await
    }

    async fn verify_from(
        &self,
        state: &ArcSwap<RuntimeSnapshot>,
        network: &EditorNetworkTracker,
    ) -> Result<()> {
        let dirs = RuntimeDirectories {
            cache_dir: PathBuf::new(),
            state_dir: PathBuf::new(),
            runtime_dir: PathBuf::new(),
        };
        let view = StateView {
            state,
            network,
            directories: &dirs,
        };
        self.verify(&view).await
    }
}
use crate::control::EditorControl;
use crate::runtime::ProviderRefreshRequestError;
use crate::runtime::snapshot::{RuntimeStores, SnapshotLoadOptions, load_snapshot_at_revision};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

struct Fixture {
    root: PathBuf,
    directories: RuntimeDirectories,
    active: PathBuf,
    edited: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-editor-test-inputs-{:032x}",
            rand::random::<u128>()
        ));
        crate::runtime::directories::ensure_private_directory(&root).unwrap();
        let directories = RuntimeDirectories {
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
        };
        directories.prepare().unwrap();
        let active = root.join("Active.conf");
        let edited = root.join("Edited.conf");
        std::fs::write(
            &active,
            "[General]\ndns-server = 192.0.2.53\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(&edited, "[Proxy]\nDraft = reject\n[Rule]\nFINAL,Draft\n").unwrap();
        Self {
            root,
            directories,
            active,
            edited,
        }
    }

    async fn snapshot(&self, revision: u64) -> Arc<RuntimeSnapshot> {
        self.snapshot_with_bundled(revision, &Default::default())
            .await
    }

    async fn snapshot_with_bundled(
        &self,
        revision: u64,
        bundled: &crate::runtime::BundledGeodata,
    ) -> Arc<RuntimeSnapshot> {
        self.snapshot_with_metrics(
            revision,
            bundled,
            &crate::runtime::stats::RuntimeMetrics::new(),
        )
        .await
    }

    async fn snapshot_with_metrics(
        &self,
        revision: u64,
        bundled: &crate::runtime::BundledGeodata,
        metrics: &Arc<crate::runtime::stats::RuntimeMetrics>,
    ) -> Arc<RuntimeSnapshot> {
        let stores =
            RuntimeStores::open_for_reload(&self.active, &self.directories.state_dir).await;
        let security =
            crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false);
        load_snapshot_at_revision(
            &self.active,
            Vec::new(),
            revision,
            &stores,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: None,
                listener_security: Some(&security),
                candidate_listener_security: None,
                mtproto_port: None,
                disable_skip_proxy: false,
                transparent_hijack_port: None,
                allow_stale_on_error: false,
                force_provider_refresh: false,
                policy_path_cache_only: true,
                remote_cache_only: true,
                remote_cache_writes: false,
                editor_source_directories: None,
                retain_profile_documents: true,
                refresh_geoip: false,
                cache_generation: None,
                provider_refresh_progress: None,
                require_complete_policy_paths: true,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: None,
                reuse_geoip: None,
                reuse_script_store: None,
                bundled_geodata: Some(bundled),
                installed_modules_dir: None,
                module_source_overrides: None,
                network: None,
                runtime_metrics: metrics,
            },
        )
        .await
        .unwrap()
    }

    async fn plane(&self) -> Arc<ControlPlane> {
        self.plane_with_default_listener(true).await
    }

    async fn plane_with_default_listener(&self, enabled: bool) -> Arc<ControlPlane> {
        self.plane_with_bundled(&Default::default(), enabled).await
    }

    async fn plane_with_bundled(
        &self,
        bundled: &crate::runtime::BundledGeodata,
        enabled: bool,
    ) -> Arc<ControlPlane> {
        let effective = crate::runtime::EffectiveConfigOptions {
            disable_default_mixed_listener: !enabled,
            ..Default::default()
        };
        self.plane_with_effective(bundled, effective).await
    }

    /// The active listeners stay on loopback; `effective` sets the
    /// overrides applied to saved and reloaded profiles.
    async fn plane_with_effective(
        &self,
        bundled: &crate::runtime::BundledGeodata,
        effective: crate::runtime::EffectiveConfigOptions,
    ) -> Arc<ControlPlane> {
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let snapshot = self.snapshot_with_metrics(7, bundled, &metrics).await;
        let stores =
            RuntimeStores::open_for_reload(&self.active, &self.directories.state_dir).await;
        let plan = crate::runtime::listen::ListenPlan::from_profile_and_startup(
            &snapshot.profile,
            &crate::runtime::listen::ListenerOverrides {
                disable_default_mixed_listener: effective.disable_default_mixed_listener,
                ..Default::default()
            },
        );
        let reload = crate::runtime::control::ReloadRuntimeConfig::new(
            &plan,
            &snapshot.profile,
            effective,
            false,
            None,
        )
        .unwrap();
        let readiness = crate::runtime::observability::readiness::RuntimeReadiness::new(0, 0);
        let (listeners, _, _) = crate::runtime::live_listeners::LiveListenerSet::new(
            Arc::new(tokio::sync::Semaphore::new(1)),
            Arc::clone(&readiness),
        );
        let (_, log_filter) = tracing_subscriber::reload::Layer::<
            tracing_subscriber::EnvFilter,
            tracing_subscriber::Registry,
        >::new(tracing_subscriber::EnvFilter::new("off"));
        Arc::new(ControlPlane::new(
            crate::runtime::control::ControlPlaneParts {
                state: Arc::new(ArcSwap::from(snapshot)),
                conn_log: crate::runtime::stats::ConnectionLog::new_inner(16, None, metrics),
                directories: self.directories.clone(),
                stores,
                events: crate::runtime::observability::events::RuntimeEventLog::new(16),
                transparent: crate::runtime::control::TransparentControl::new(
                    None, None, None, reload,
                ),
                readiness,
                listeners,
                log_filter,
                profile_log_reload: false,
                stop_token: tokio_util::sync::CancellationToken::new(),
                embedded_host: true,
            },
        ))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

const MANAGED_URL: &str = "https://profiles.example.test/managed";

fn managed_text(policy: &str) -> String {
    format!(
        "#!MANAGED-CONFIG {MANAGED_URL}\n[General]\ndns-server = 192.0.2.53\n[Rule]\nFINAL,{policy}\n"
    )
}

fn seed_managed_cache(fixture: &Fixture, text: &str) {
    let path = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir,
        "managed-profile",
        MANAGED_URL,
    );
    crate::runtime::directories::ensure_private_directory(path.parent().unwrap()).unwrap();
    crate::runtime::provider::remote_cache::write_cache_atomic(&path, text.as_bytes()).unwrap();
}

async fn managed_cache(fixture: &Fixture) -> Vec<u8> {
    let reader =
        crate::runtime::provider::cache_generation::CacheRead::open(&fixture.directories.cache_dir)
            .await
            .unwrap();
    std::fs::read(crate::runtime::provider::remote_cache::cache_file(
        &reader.root,
        "managed-profile",
        MANAGED_URL,
    ))
    .unwrap()
}

/// Serves `DOMAIN,new.example.test` at `/good` and HTTP 500 elsewhere,
/// recording each requested path.
async fn serve_rule_sets() -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let server = tokio::spawn({
        let requests = Arc::clone(&requests);
        async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                let read = socket.read(&mut request).await.unwrap();
                let path = String::from_utf8_lossy(&request[..read])
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                let response = if path == "/good" {
                    let body = "DOMAIN,new.example.test\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                requests.lock().unwrap().push(path);
                let _ = socket.write_all(response.as_bytes()).await;
            }
        }
    });
    (address, requests, server)
}

fn seed_rule_set_cache(fixture: &Fixture, url: &str, text: &str, age: std::time::Duration) {
    let path = crate::runtime::provider::remote_cache::cache_file(
        &fixture.directories.cache_dir,
        "ruleset",
        url,
    );
    crate::runtime::directories::ensure_private_directory(path.parent().unwrap()).unwrap();
    crate::runtime::provider::remote_cache::write_cache_atomic(&path, text.as_bytes()).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - age)
        .unwrap();
}

async fn serve_independent_rules(
    bodies: Vec<String>,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<usize>>>,
    Vec<Arc<tokio::sync::Semaphore>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let gates: Vec<_> = bodies
        .iter()
        .map(|_| Arc::new(tokio::sync::Semaphore::new(0)))
        .collect();
    let server = tokio::spawn({
        let gates = gates.clone();
        let requests = Arc::clone(&requests);
        async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let gates = gates.clone();
                let bodies = bodies.clone();
                let requests = Arc::clone(&requests);
                connections.spawn(async move {
                    let mut bytes = [0;4096];
                    let count = socket.read(&mut bytes).await.unwrap();
                    let request = String::from_utf8_lossy(&bytes[..count]);
                    let index: usize = request.split_whitespace().nth(1).unwrap().trim_start_matches('/').parse().unwrap();
                    requests.lock().unwrap().push(index);
                    let _permit = gates[index].acquire().await.unwrap();
                    let body = &bodies[index];
                    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                });
                while connections.try_join_next().is_some() {}
            }
        }
    });
    (address, requests, gates, server)
}

async fn wait_independent(predicate: impl Fn() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !predicate() {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
}

async fn independent_plane(
    fixture: &Fixture,
    address: std::net::SocketAddr,
    count: usize,
) -> Arc<ControlPlane> {
    let mut rules = String::new();
    for index in 0..count {
        let url = format!("http://{address}/{index}");
        seed_rule_set_cache(
            fixture,
            &url,
            &format!("DOMAIN,old-{index}.example.test\n"),
            std::time::Duration::from_secs(7200),
        );
        rules.push_str(&format!("RULE-SET,{url},REJECT,update-interval=3600\n"));
    }
    std::fs::write(
        &fixture.active,
        format!("[General]\ndns-server=192.0.2.53\n[Rule]\n{rules}FINAL,DIRECT\n"),
    )
    .unwrap();
    fixture.plane_with_default_listener(false).await
}

#[cfg(unix)]
fn draft_storage(fixture: &Fixture) -> crate::runtime::ProxyEditorStorage {
    let parent = fixture.root.join("drafts");
    crate::runtime::directories::ensure_private_directory(&parent).unwrap();
    crate::runtime::ProxyEditorStorage::create(&parent, &fixture.directories).unwrap()
}

#[cfg(unix)]
async fn owned_session(
    fixture: &Fixture,
    plane: &Arc<ControlPlane>,
) -> (EditorDraftTestSession, PathBuf, Weak<RuntimeSnapshot>) {
    let storage = draft_storage(fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .cache_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let inputs = EditorControl::new(plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("direct").unwrap(),
            lease,
        )
        .await
        .unwrap();
    let graph = Arc::downgrade(&draft.snapshot);
    (draft.into_test_session(storage).unwrap(), root, graph)
}

#[cfg(unix)]
async fn authorization_session(
    fixture: &Fixture,
    plane: &Arc<ControlPlane>,
    up: &str,
) -> (
    EditorTailscaleAuthorizationSession,
    PathBuf,
    PathBuf,
    PathBuf,
) {
    use std::os::unix::fs::PermissionsExt;
    let original = "[Proxy]\nDraft=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\nexit-node=auto\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&fixture.edited, original).unwrap();
    let daemon = fixture.root.join("mock-daemon");
    let cli = fixture.root.join("mock-cli");
    std::fs::write(&daemon, "#!/bin/sh\nset -eu\numask 077\ntouch \"$0.started\"\nfor arg in \"$@\"; do case \"$arg\" in --state=*) printf '%s' 'mock-draft-identity' > \"${arg#--state=}\" ;; esac; done\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 30\n").unwrap();
    std::fs::write(&cli, format!("#!/bin/sh\nset -eu\ncase \"$2\" in\nup) printf '%s\\n' \"$@\" > \"$0.up\"\n{up}\n;;\nstatus) if test -f \"$0.approved\"; then printf '%s' '{{\"BackendState\":\"Running\"}}'; else printf '%s' '{{\"BackendState\":\"NeedsMachineAuth\"}}'; fi ;;\n*) touch \"$0.unexpected\"; exit 19 ;;\nesac\n")).unwrap();
    for path in [&daemon, &cli] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for marker in [
        "mock-daemon.started",
        "mock-cli.approved",
        "mock-cli.unexpected",
        "mock-cli.up",
    ] {
        let path = fixture.root.join(marker);
        if path.exists() {
            std::fs::remove_file(path).unwrap();
        }
    }
    let storage = draft_storage(fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .state_dir
        .parent()
        .unwrap()
        .to_path_buf();
    let inputs = EditorControl::new(plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let draft = EditorControl::new(plane)
        .build_editor_draft_configuration(
            inputs,
            &crate::profile::parse_proxy_definition("tailscale,section-name=mock-tailnet").unwrap(),
            lease,
        )
        .await
        .unwrap();
    let mut session = draft.into_tailscale_authorization_session(storage).unwrap();
    session.set_test_binaries(&daemon, &cli);
    assert!(!daemon.with_extension("started").exists());
    (session, root, daemon, cli)
}

#[cfg(unix)]
async fn authorization_save_drafts(
    fixture: &Fixture,
    plane: &Arc<ControlPlane>,
    with_keystore: bool,
) -> (
    crate::section::preview::EditorProxySaveDraft,
    Option<crate::section::preview::EditorKeystoreDraft>,
) {
    use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::section::preview::{
        EditorKeystoreDraft, EditorKeystoreDraftSource, EditorProxySaveDraft,
        read_cached_named_tunnel_proxy_sources,
    };
    let original = std::fs::read_to_string(&fixture.edited).unwrap();
    let entry = crate::profile::proxy_profile_entries(&original)
        .unwrap()
        .remove(0);
    let definition = entry.definition.unwrap();
    let inputs = EditorControl::new(plane)
        .read_editor_test_inputs(&fixture.edited, None, 7)
        .await
        .unwrap();
    let context = read_cached_named_tunnel_proxy_sources(
        &fixture.edited,
        &fixture.edited,
        &fixture.directories.cache_dir,
        None,
        &definition,
        Some(inputs.sources.binding()),
    )
    .await
    .unwrap();
    let node = EditorProxySaveDraft::NamedTunnel {
        original_name: None,
        draft: crate::named_tunnel::sources::BoundNamedTunnelProxyDraft {
            profile_path: fixture.edited.clone(),
            proxy_path: fixture.edited.clone(),
            installed_dir: None,
            expected_binding: context.sources.binding,
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition,
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: context.sources.tunnel_sources[0].path.clone(),
                section: "Tailscale".into(),
                name: "mock-tailnet".into(),
                changes: vec![crate::profile::ProfileValueChange {
                    key: "hostname".into(),
                    expected_value: String::new(),
                    value: Some("mock-editor-device".into()),
                }],
                declarations: vec![],
                blocks: vec![],
            }],
            acknowledge_shared_references: false,
        },
    };
    let keystore = with_keystore.then(|| EditorKeystoreDraft {
        expected_binding: inputs.sources.binding().into(),
        sources: vec![EditorKeystoreDraftSource {
            path: fixture.root.join("DraftKeys.conf").canonicalize().unwrap(),
            original: std::fs::read_to_string(fixture.root.join("DraftKeys.conf")).unwrap(),
            mutations: vec![crate::profile::KeystoreProfileMutation::Add {
                name: "DraftKey".into(),
                definition: crate::profile::parse_keystore_definition(
                    "type=openssh-private-key,base64=bW9jay1rZXk=",
                )
                .unwrap(),
            }],
        }],
        steps: vec![],
    });
    (node, keystore)
}

#[cfg(unix)]
async fn exercise_current_profile_copy_save(interrupted: &str) {
    use crate::named_tunnel::editor::ProxyDraftMutation;
    use crate::named_tunnel::sources::{BoundNamedTunnelProxyDraft, EditorNamedTunnelDraft};
    use EditorTailscaleAuthorizationTaskStatus as Status;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("Copy activation integration requires loopback TCP binding");
    drop(listener);
    let mut fixture = Fixture::new();
    let seed = fixture.plane().await;
    let mut request =
        authorization_request(&fixture, &seed, "mock-seed-owner", "touch \"$0.approved\"").await;
    let source = "[General]\nmixed-port=0\ndns-server=127.0.0.1:9\n[Proxy]\nOriginal=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\n#!include Tunnel.conf\n[Rule]\nFINAL,DIRECT\n";
    let tunnel = fixture.root.join("Tunnel.conf");
    let tunnel_source = "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\nexit-node=auto\nauto-add-magic-dns-rule=false\n";
    std::fs::write(&fixture.edited, source).unwrap();
    std::fs::write(&tunnel, tunnel_source).unwrap();
    // Copy graphs address their root canonically; temp directories may be symlinks.
    fixture.active = fixture.edited.canonicalize().unwrap();
    let plane = fixture.plane().await;
    let tasks = plane
        .extensions()
        .get_or_init::<authorization_tasks::EditorTailscaleAuthorizationTasks>();
    let owner = tasks.create_owner().unwrap();
    let original = plane.state.load_full();
    let entry = crate::profile::proxy_profile_entries(source)
        .unwrap()
        .remove(0);
    // The control plane binds drafts to its installed module directory.
    let installed_dir = fixture.directories.state_dir.join("modules");
    let prepared = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
        &fixture.edited,
        &fixture.edited,
        &fixture.directories.cache_dir,
        Some(&installed_dir),
        entry.definition.unwrap(),
    )
    .await
    .unwrap();
    let graph = Arc::new(prepared.graph);
    assert!(!graph.graph().new_documents.is_empty());
    let copied_section = prepared.sources.sources.name.clone();
    let draft = BoundNamedTunnelProxyDraft {
        profile_path: fixture.edited.clone(),
        proxy_path: fixture.edited.clone(),
        installed_dir: Some(installed_dir),
        expected_binding: prepared.sources.sources.binding,
        mutation: ProxyDraftMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            name: "Copy".into(),
            definition: prepared.definition.clone(),
        },
        tunnel_sources: Vec::new(),
        acknowledge_shared_references: false,
    };
    request.owner = owner.clone();
    request.definition = prepared.definition;
    request.expected_binding = Some(prepared.sources.namespace_binding);
    request.named_tunnel_draft = Some(EditorNamedTunnelDraft {
        draft: serde_json::from_slice(&serde_json::to_vec(&draft).unwrap()).unwrap(),
        original_name: None,
        copy_graph: Some(graph),
    });
    let available_permits = tasks.available_permits();
    let task = tasks.start(EditorControl::new(&plane), request).unwrap();
    wait_authorization_task(&tasks, &owner, &task.id, Status::Authorized).await;
    tasks
        .stage_identity(EditorControl::new(&plane), &owner, &task.id)
        .await
        .unwrap();
    let preview = EditorControl::new(&plane)
        .prepare_editor_tailscale_copy_save_preview(&owner, &task.id, draft, None, false)
        .await
        .unwrap();
    let plan = preview.plan().plan();
    let stage = |target: &Path, body: &str, extension: &str| {
        let path = target.with_extension(extension);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(body.as_bytes()).unwrap();
        EditorTailscaleCandidateFile {
            target: target.to_path_buf(),
            path,
        }
    };
    let creations = plan
        .new_documents
        .iter()
        .map(|document| stage(&document.path, &document.source, "candidate"))
        .collect::<Vec<_>>();
    let candidates = plan
        .edit
        .documents
        .iter()
        .filter(|document| document.original != document.source)
        .map(|document| stage(&document.path, &document.source, "candidate"))
        .collect::<Vec<_>>();
    let restores = plan
        .edit
        .documents
        .iter()
        .filter(|document| document.original != document.source)
        .map(|document| stage(&document.path, &document.original, "restore"))
        .collect::<Vec<_>>();
    let (publication, receipt) = EditorControl::new(&plane)
        .prepare_editor_tailscale_copy_files(
            &owner,
            &task.id,
            &preview.id,
            (creations.clone(), candidates.clone(), restores.clone()),
        )
        .await
        .unwrap();
    let token = EditorControl::new(&plane)
        .begin_editor_tailscale_copy_file_publication(
            &owner,
            &task.id,
            &preview.id,
            &publication,
            &receipt,
        )
        .await
        .unwrap();
    for file in creations.iter().chain(&candidates) {
        std::fs::rename(&file.path, &file.target).unwrap();
    }
    let ids = (&preview.id[..], &publication[..], &token[..]);
    tasks
        .publish_registration(EditorControl::new(&plane), &owner, &task.id, ids)
        .await
        .unwrap();
    tasks
        .prepare_candidate_runtime(EditorControl::new(&plane), &owner, &task.id, ids)
        .await
        .unwrap();
    let intent = tasks
        .prepare_runtime_commit(EditorControl::new(&plane), &owner, &task.id, ids)
        .await
        .unwrap();
    tasks
        .prepare_production_runtime(EditorControl::new(&plane), &owner, &task.id, ids, &intent)
        .await
        .unwrap();
    tasks
        .exchange_registration_selection(EditorControl::new(&plane), &owner, &task.id, ids, &intent)
        .await
        .unwrap();
    let completed = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let decided = Arc::new(tokio::sync::Notify::new());
    let decision_gate = Arc::new(tokio::sync::Semaphore::new(0));
    struct ReleaseGate(Arc<tokio::sync::Semaphore>);
    impl Drop for ReleaseGate {
        fn drop(&mut self) {
            self.0.add_permits(1);
        }
    }
    let _release = ReleaseGate(Arc::clone(&gate));
    let _release_decision = ReleaseGate(Arc::clone(&decision_gate));
    {
        let session = tasks.session_owner(&owner, &task.id);
        let mut session = session.lock().await;
        session.pause_current_activation(Arc::clone(&decided), Arc::clone(&decision_gate));
        session.pause_current_completion(Arc::clone(&completed), Arc::clone(&gate));
    }
    let worker_plane = Arc::clone(&plane);
    let worker_owner = owner.clone();
    let worker_task = task.id.clone();
    let worker_ids = [
        preview.id.clone(),
        publication.clone(),
        token.clone(),
        intent.clone(),
    ];
    let mut worker = tokio::spawn(async move {
        EditorControl::new(&worker_plane)
            .commit_editor_tailscale_current_save(
                &worker_owner,
                &worker_task,
                &worker_ids[0],
                &worker_ids[1],
                &worker_ids[2],
                &worker_ids[3],
            )
            .await
    });
    tokio::select! {
        _ = decided.notified() => {},
        outcome = &mut worker => panic!("copy save did not decide activation: {outcome:?}"),
        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => panic!("copy save did not reach decision"),
    }
    assert!(Arc::ptr_eq(&plane.state.load_full(), &original));
    assert_eq!(tasks.available_permits(), available_permits - 1);
    match interrupted {
        "normal" => {}
        "cancel" => {
            tasks.cancel(&owner, &task.id).unwrap();
        }
        "drop" => worker.abort(),
        _ => unreachable!(),
    }
    decision_gate.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), completed.notified())
        .await
        .unwrap();
    let active = plane.state.load_full();
    assert!(!Arc::ptr_eq(&active, &original));
    assert_eq!(active.revision, original.revision + 1);
    assert!(
        active
            .profile
            .sections_named("Tailscale")
            .any(|section| section.arg.as_deref() == Some(&copied_section))
    );
    assert_eq!(std::fs::read_to_string(&tunnel).unwrap(), tunnel_source);
    for document in &plan.new_documents {
        assert_eq!(
            std::fs::read_to_string(&document.path).unwrap(),
            document.source
        );
    }
    let journal_path = fixture
        .directories
        .state_dir
        .join("tailscale/transactions-v1")
        .join(format!("{publication}.json"));
    let records = serde_json::Deserializer::from_slice(&std::fs::read(&journal_path).unwrap())
        .into_iter::<serde_json::Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(records.len(), 8);
    assert_eq!(records[6]["phase"], "runtime_activation_decided");
    assert_eq!(records[7]["phase"], "runtime_activated");
    assert_eq!(records[7]["active_revision"], active.revision);
    gate.add_permits(1);
    let outcome = worker.await;
    match interrupted {
        "normal" => assert_eq!(outcome.unwrap().unwrap(), intent),
        "cancel" => assert!(outcome.unwrap().is_err()),
        "drop" => assert!(outcome.unwrap_err().is_cancelled()),
        _ => unreachable!(),
    }
    wait_authorization_task(&tasks, &owner, &task.id, Status::Saved).await;
    assert_eq!(tasks.available_permits(), available_permits);
    assert!(!journal_path.exists());
    // Restore staging remains owned by the caller that created it.
    for file in &restores {
        std::fs::remove_file(&file.path).unwrap();
    }
    assert!(!tasks.storage_root(&task.id).exists());
    plane.listeners.lock().await.stop_accepting().await;
    tasks
        .shutdown(std::time::Duration::from_secs(2))
        .await
        .unwrap();
}

#[cfg(unix)]
async fn authorization_request(
    fixture: &Fixture,
    plane: &Arc<ControlPlane>,
    owner: &str,
    up: &str,
) -> EditorTailscaleAuthorizationRequest {
    let (mut session, _, daemon, cli) = authorization_session(fixture, plane, up).await;
    session.discard().await.unwrap();
    EditorTailscaleAuthorizationRequest {
        owner: owner.to_string(),
        path: fixture.edited.clone(),
        source_path: fixture.edited.clone(),
        expected_binding: None,
        expected_revision: 7,
        definition: crate::profile::parse_proxy_definition("tailscale,section-name=mock-tailnet")
            .unwrap(),
        named_tunnel_draft: None,
        keystore_draft: None,
        mock_binaries: Some((daemon, cli)),
    }
}

#[cfg(unix)]
async fn wait_authorization_task(
    tasks: &authorization_tasks::EditorTailscaleAuthorizationTasks,
    owner: &str,
    id: &str,
    expected: EditorTailscaleAuthorizationTaskStatus,
) -> EditorTailscaleAuthorizationTaskView {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let view = tasks.get(owner, id).expect("owned task");
            if view.task.status == expected {
                return view;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "task did not reach {expected:?}: {:?}",
            tasks.get(owner, id).map(|view| view.task.status)
        )
    })
}

#[cfg(unix)]
async fn session_request(stream: &mut tokio::net::TcpStream) {
    let _ = session_request_text(stream).await;
}

#[cfg(unix)]
async fn session_request_text<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
    use tokio::io::AsyncReadExt;
    let mut request = Vec::new();
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let mut bytes = [0; 1024];
        let count = stream.read(&mut bytes).await.unwrap();
        assert!(count > 0 && request.len() + count <= 8192);
        request.extend_from_slice(&bytes[..count]);
    }
    String::from_utf8(request).unwrap()
}

#[cfg(unix)]
fn task_request(fixture: &Fixture, definition: &str) -> EditorDraftTestRequest {
    EditorDraftTestRequest {
        path: fixture.edited.clone(),
        expected_binding: None,
        expected_revision: 7,
        definition: crate::profile::parse_proxy_definition(definition).unwrap(),
        named_tunnel_draft: None,
        keystore_draft: None,
        timeout: std::time::Duration::from_secs(5),
    }
}

#[cfg(unix)]
async fn named_tunnel_request(
    fixture: &Fixture,
    definition: &str,
    changes: Vec<crate::profile::ProfileValueChange>,
) -> EditorDraftTestRequest {
    use crate::named_tunnel::editor::{NamedTunnelSourceDraft, ProxyDraftMutation};
    use crate::named_tunnel::sources::BoundNamedTunnelProxyDraft;
    let mut request = task_request(fixture, definition);
    let installed_dir = fixture.directories.state_dir.join("modules");
    let sources = crate::section::preview::read_cached_named_tunnel_proxy_sources(
        &fixture.edited,
        &fixture.edited,
        &fixture.directories.cache_dir,
        Some(&installed_dir),
        &request.definition,
        None,
    )
    .await
    .unwrap();
    let original = std::fs::read_to_string(&fixture.edited).unwrap();
    let entry = crate::profile::proxy_profile_entries(&original)
        .unwrap()
        .into_iter()
        .find(|entry| entry.name == "Draft")
        .unwrap();
    let tunnel = sources.sources.tunnel_sources.last().unwrap();
    request.named_tunnel_draft = Some(crate::named_tunnel::sources::EditorNamedTunnelDraft {
        original_name: None,
        copy_graph: None,
        draft: BoundNamedTunnelProxyDraft {
            profile_path: sources.sources.profile_path,
            proxy_path: sources.sources.proxy_path,
            installed_dir: Some(installed_dir),
            expected_binding: sources.sources.binding,
            mutation: ProxyDraftMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line,
                definition: request.definition.clone(),
            },
            tunnel_sources: vec![NamedTunnelSourceDraft {
                path: tunnel.path.clone(),
                section: sources.sources.section,
                name: sources.sources.name,
                changes,
                declarations: Vec::new(),
                blocks: Vec::new(),
            }],
            acknowledge_shared_references: false,
        },
    });
    request.expected_binding = Some(sources.namespace_binding);
    request
}

#[cfg(unix)]
async fn wait_editor_task(
    manager: &tasks::EditorDraftTestTasks,
    id: &str,
    status: EditorDraftTestTaskStatus,
) -> EditorDraftTestTask {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let task = manager.get(id).unwrap();
            if task.status == status {
                return task;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap()
}

#[cfg(unix)]
async fn prepared_protocol_session(
    fixture: &Fixture,
    plane: &Arc<ControlPlane>,
    definition: &str,
) -> (EditorDraftTestSession, PathBuf) {
    let storage = draft_storage(fixture);
    let lease = storage.lease().unwrap();
    let root = lease
        .directories()
        .state_dir
        .parent()
        .unwrap()
        .to_path_buf();
    drop(lease);
    let mut session = EditorDraftTestSession::unprepared(storage);
    session
        .prepare_from_source(
            &EditorControl::new(plane),
            EditorDraftTestSource {
                path: &fixture.edited,
                expected_binding: None,
                expected_revision: 7,
            },
            &crate::profile::parse_proxy_definition(definition).unwrap(),
            std::time::Duration::from_secs(3),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();
    (session, root)
}
