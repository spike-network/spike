use super::*;
use std::fs::{self, File, TryLockError};
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const STORE: &str = ".spike-client-policies-v1";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-profile-lease-{:032x}",
            rand::random::<u128>()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn initialize(&self) -> File {
        fs::create_dir(self.0.join(STORE)).unwrap();
        let lock = File::create(self.0.join(STORE).join("readers.lock")).unwrap();
        fs::write(
            self.0.join(STORE).join("old.sgmodule"),
            "#!spike-managed-client-policy=true\n[Rule]\nSRC-IP,192.0.2.8,REJECT\n",
        )
        .unwrap();
        lock
    }

    fn profile(&self, remote: Option<&str>, module: bool) -> PathBuf {
        let path = self.0.join("profile.conf");
        let mut body = String::new();
        if let Some(url) = remote {
            body.push_str(&format!("[Host]\n#!include {url}\n"));
        }
        if module {
            body.push_str(&format!("[Module]\nManaged = {STORE}/old.sgmodule\n"));
        }
        body.push_str("[Rule]\nFINAL,DIRECT\n");
        fs::write(&path, body).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect("profile lease fixture stalled")
}

async fn load(path: &Path, base: Option<PathBuf>) -> Result<Profile> {
    load_profile_with_cache_mode(
        path,
        &ParseOptions {
            expand_includes: true,
            base_dir: base,
            ..Default::default()
        },
        &path.parent().unwrap().join("cache"),
        false,
        false,
        &remote_cache::RemoteFetchPolicy::default(),
        None,
    )
    .await
}

struct Remote {
    url: String,
    arrived: oneshot::Receiver<()>,
    release: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Remote {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hosts.conf", listener.local_addr().unwrap());
        let (arrived_tx, arrived) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            arrived_tx.send(()).unwrap();
            if release_rx.await.is_err() {
                return;
            }
            let body = "[Host]\nfixture.example.test = 203.0.113.1\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        Self {
            url,
            arrived,
            release: Some(release),
            task,
        }
    }

    async fn complete(&mut self) {
        self.release.take().unwrap().send(()).unwrap();
        bounded(&mut self.task).await.unwrap();
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn assert_module_applied(profile: &Profile) {
    assert!(profile.sections_named("Rule").any(|section| {
        section.entries.iter().any(|entry| {
            matches!(entry, Entry::List { value, .. } if value == "SRC-IP,192.0.2.8,REJECT")
        })
    }));
}

#[tokio::test]
async fn reader_lease_spans_remote_fetch_and_module_expansion() {
    let fixture = Fixture::new();
    let collector = fixture.initialize();
    let mut remote = Remote::new().await;
    let path = fixture.profile(Some(&remote.url), true);
    let reader = load(&path, None);
    tokio::pin!(reader);
    tokio::select! {
        result = &mut reader => panic!("load ended before remote response: {result:?}"),
        result = bounded(&mut remote.arrived) => result.unwrap(),
    }
    assert!(matches!(
        collector.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    remote.complete().await;
    assert_module_applied(&bounded(reader).await.unwrap());
    collector.try_lock().unwrap();
}

#[tokio::test]
async fn cancelling_remote_load_releases_the_reader_lease() {
    let fixture = Fixture::new();
    let collector = fixture.initialize();
    let mut remote = Remote::new().await;
    let path = fixture.profile(Some(&remote.url), true);
    let mut reader = Box::pin(load(&path, None));
    tokio::select! {
        result = &mut reader => panic!("load ended before remote response: {result:?}"),
        result = bounded(&mut remote.arrived) => result.unwrap(),
    }
    assert!(matches!(
        collector.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    drop(reader);
    collector.try_lock().unwrap();
    drop(remote.release.take());
    bounded(&mut remote.task).await.unwrap();
}

#[tokio::test]
async fn first_store_publication_during_remote_fetch_requires_a_fresh_load() {
    let fixture = Fixture::new();
    let mut remote = Remote::new().await;
    let path = fixture.profile(Some(&remote.url), false);
    let reader = load(&path, None);
    tokio::pin!(reader);
    tokio::select! {
        result = &mut reader => panic!("load ended before remote response: {result:?}"),
        result = bounded(&mut remote.arrived) => result.unwrap(),
    }
    let _collector = fixture.initialize();
    fixture.profile(Some(&remote.url), true);
    remote.complete().await;
    let error = bounded(reader).await.unwrap_err();
    assert!(error.to_string().contains("store appeared"), "{error:#}");
    fixture.profile(None, true);
    assert_module_applied(&bounded(load(&path, None)).await.unwrap());
}

#[tokio::test]
async fn lease_precedes_first_main_read_and_uses_module_base_override() {
    let fixture = Fixture::new();
    let modules = Fixture::new();
    let collector = modules.initialize();
    collector.try_lock().unwrap();
    let path = fixture.profile(None, true);
    fs::write(&path, "[invalid\n").unwrap();
    let reader = load(&path, Some(modules.0.clone()));
    tokio::pin!(reader);
    assert!(
        tokio::time::timeout(Duration::from_millis(40), &mut reader)
            .await
            .is_err(),
        "must wait for the lease before parsing the invalid main"
    );
    fixture.profile(None, true);
    drop(collector);
    assert_module_applied(&bounded(reader).await.unwrap());
}

#[tokio::test]
async fn failed_module_expansion_releases_the_reader_lease() {
    let fixture = Fixture::new();
    let collector = fixture.initialize();
    let path = fixture.profile(None, true);
    fs::write(
        fixture.0.join(STORE).join("old.sgmodule"),
        "[Proxy]\nMock = http, proxy.example.test, 8080\n",
    )
    .unwrap();
    let error = bounded(load(&path, None)).await.unwrap_err();
    assert!(error.to_string().contains("apply modules"), "{error:#}");
    collector.try_lock().unwrap();
}
