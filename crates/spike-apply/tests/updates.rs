//! Local release fixtures. The fake transport never opens a socket.
#![cfg(unix)]
mod common;
use common::*;
use serde_json::{Value, json};
use std::fs;

fn release(repo: &str, version: &str) -> Value {
    let filename = match repo {
        "spike" => format!(
            "spike-v{version}-{}-unknown-linux-musl.tar.gz",
            std::env::consts::ARCH
        ),
        _ => format!("luci-app-spike-v{version}-all.tar.gz"),
    };
    let root = format!("https://api.github.com/repos/spike-network/{repo}/releases/assets");
    json!({"tag_name":format!("v{version}"), "draft":false, "prerelease":version.contains('-'),
        "body":"mock-notes", "published_at":"2026-12-31T00:00:00Z", "assets":[
            {"name":"RELEASE-MANIFEST.json","url":format!("{root}/1")},
            {"name":filename,"url":format!("{root}/2")}]})
}

fn updates_fixture() -> Fixture {
    let f = transaction_fixture();
    f.script("mock-binary", "echo 'spike 0.1.0 (mock-old)'");
    fs::create_dir_all(f.path("luci-root/usr/share/spike")).unwrap();
    fs::write(
        f.path("luci-root/usr/share/spike/luci-version"),
        "0.1.0-20261231080000-ffffffff\n",
    )
    .unwrap();
    fs::create_dir_all(f.path("state")).unwrap();
    fs::write(f.path("state/active.uci"), "mock-active").unwrap();
    fs::write(f.path("running"), "").unwrap();
    f.script(
        "uci",
        r#"
        case "$3" in
            spike.main.luci_release_channel) echo dev ;;
            spike.main.core_download_source) cat "$MOCK_ROOT/source" ;;
            spike.main.core_github_token) echo mock_secret ;;
            spike.main.mixed_port) echo 4567 ;;
            *.main.mixed_port) echo 6152 ;;
            *.main.proxy_auth) echo mock-user:mock-pass ;;
            *) exit 1 ;;
        esac
    "#,
    );
    fs::write(f.path("source"), "auto").unwrap();
    let mut draft = release("spike", "4.0.0");
    draft["draft"] = json!(true);
    let mut forged = release("spike", "3.0.0");
    forged["assets"][1]["url"] = json!("https://example.test/2");
    fs::write(
        f.path("spike"),
        json!([
            release("spike", "0.2.0"),
            draft,
            forged,
            release("spike", "0.3.0-beta.1"),
            release("spike", "0.1.0")
        ])
        .to_string(),
    )
    .unwrap();
    fs::write(
        f.path("luci-app-spike"),
        json!([
            release("luci-app-spike", "0.1.0-20261231195930-00000000"),
            release("luci-app-spike", "0.1.0-20261231080000-ffffffff"),
            release("luci-app-spike", "0.2.0")
        ])
        .to_string(),
    )
    .unwrap();
    f.script(
        "curl",
        r#"
        config="$(cat)"
        while [ "$1" != --output ]; do shift; done
        case "$3" in
            */spike/releases\?*) name=spike ;;
            */luci-app-spike/releases\?*) name=luci-app-spike ;;
            *) exit 1 ;;
        esac
        case "$config" in
            *'proxy = "http://127.0.0.1:6152"'*'proxy-user = "mock-user:mock-pass"'*)
                echo proxy >> "$MOCK_ROOT/log"
                if [ -f "$MOCK_ROOT/transport-error" ]; then
                    echo partial > "$2"; exit "$(cat "$MOCK_ROOT/transport-error")"
                fi ;;
            *'proxy = ""'*'noproxy = "*"'*) echo direct >> "$MOCK_ROOT/log" ;;
            *) exit 1 ;;
        esac
        cp "$MOCK_ROOT/$name" "$2"
    "#,
    );
    f
}

#[test]
fn independent_discovery_uses_applied_proxy_then_direct_and_never_network_on_status() {
    let f = updates_fixture();
    fs::write(f.path("transport-error"), "7").unwrap();
    let op = submit(&f, "check-updates", None);
    let state = f.terminal(&op);
    assert_eq!(state["result"], "succeeded", "{state}");
    let data = f.reply(&["update-status"], 0);
    for key in ["core", "luci"] {
        assert_eq!(data[key]["available"], true, "{data}");
        assert_eq!(data[key]["notes"], "mock-notes");
    }
    assert_eq!(data["core"]["latest"], "0.2.0");
    assert_eq!(data["luci"]["latest"], "0.1.0-20261231195930-00000000");
    assert_eq!(bytes(&f, "log"), b"proxy\ndirect\nproxy\ndirect\n");
    assert!(!data.to_string().contains("mock_secret"));
    assert!(!f.path(&format!("operations/{op}/core")).exists());
    fs::write(f.path("spike"), b"{}").unwrap();
    fs::remove_file(f.path("transport-error")).unwrap();
    let op = submit(&f, "check-updates", None);
    assert_eq!(f.terminal(&op)["result"], "failed");
    let data = f.reply(&["update-status"], 0);
    assert_eq!(data["core"]["failed"], true);
    assert_eq!(data["core"]["latest"], "");
    assert_eq!(data["luci"]["available"], true);
    assert_eq!(
        bytes(&f, "log"),
        b"proxy\ndirect\nproxy\ndirect\nproxy\nproxy\n"
    );
}

#[test]
fn no_direct_retry_for_certificate_errors_or_explicit_proxy() {
    for (source, error) in [("auto", "60"), ("spike", "7")] {
        let f = updates_fixture();
        fs::write(f.path("source"), source).unwrap();
        fs::write(f.path("transport-error"), error).unwrap();
        let op = submit(&f, "check-updates", None);
        assert_eq!(f.terminal(&op)["result"], "failed");
        assert_eq!(bytes(&f, "log"), b"proxy\nproxy\n");
    }
}
