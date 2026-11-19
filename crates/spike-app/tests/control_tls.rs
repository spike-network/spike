use base64::Engine as _;
use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PASSWORD: &str = "mock-secret";

struct RunningSpike {
    child: Child,
    profile: PathBuf,
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn test_ca() -> (String, reqwest::Certificate) {
    let mut params = CertificateParams::new(vec!["Spike Test CA".into()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(params, key).unwrap();
    let chain = PrivateKeyChain::new(
        "control-ca",
        PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
        [Certificate::from_der(ca.der()).unwrap()],
    );
    let mut store = KeyStore::new();
    store.add_entry("control-ca", KeyStoreEntry::PrivateKeyChain(chain));
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(store.writer(PASSWORD).write().unwrap());
    (encoded, reqwest::Certificate::from_der(ca.der()).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_authenticated_https_with_mitm_ca() {
    spike_core::runtime::ensure_rustls_provider();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let (encoded, ca) = test_ca();
    let profile = std::env::temp_dir().join(format!(
        "spike-control-tls-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(
        &profile,
        format!(
            "[General]\nhttp-api = {PASSWORD}@127.0.0.1:{port}\nhttp-api-tls = true\n\
             [MITM]\nca-p12 = {encoded}\nca-passphrase = {PASSWORD}\n\
             [Rule]\nFINAL,DIRECT\n"
        ),
    )
    .unwrap();
    let child = spike_command()
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--no-profile-watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut runtime = RunningSpike { child, profile };
    let client = reqwest::Client::builder()
        .add_root_certificate(ca)
        .no_proxy()
        .build()
        .unwrap();
    let url = format!("https://127.0.0.1:{port}/health");
    let mut last_error = None;
    for _ in 0..120 {
        match client.get(&url).bearer_auth(PASSWORD).send().await {
            Ok(response) => {
                assert!(response.status().is_success());
                let body = response.text().await.unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&body).unwrap()["ok"],
                    true
                );
                return;
            }
            Err(error) => {
                last_error = Some(format!("{error:?}"));
                if let Some(status) = runtime.child.try_wait().unwrap() {
                    panic!("Spike exited before HTTPS startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    panic!("HTTPS control API did not become ready: {last_error:?}");
}

/// Spike command with cache and state redirected to a private per-process
/// directory, so tests never read or write the developer's real directories.
fn spike_command() -> std::process::Command {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("xdg-{}", std::process::id()));
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}
