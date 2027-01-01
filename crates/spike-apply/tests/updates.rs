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
    // On first boot only the managed process knows the applied listener.
    let process = f.path("proc/42424");
    fs::create_dir_all(process.join("net")).unwrap();
    fs::create_dir_all(process.join("fd")).unwrap();
    std::os::unix::fs::symlink(f.path("bin/mock-binary"), process.join("exe")).unwrap();
    std::os::unix::fs::symlink("socket:[49]", process.join("fd/5")).unwrap();
    fs::write(process.join("cmdline"), format!(
        "spike\0run\0--file\0{}\0--api-client-generation\0mock-generation\0--listen\x000.0.0.0\0--mixed-port\x006152\0",
        f.path("etc/profiles/.spike-effective").display())).unwrap();
    fs::write(
        process.join("environ"),
        b"SPIKE_PROXY_AUTH=mock-user:mock-pass\0",
    )
    .unwrap();
    fs::write(
        process.join("net/tcp"),
        "mock-header\n 0: 00000000:1808 00000000:0000 0A 0 0 0 0 0 49\n",
    )
    .unwrap();
    fs::write(f.path("running"), "").unwrap();
    f.script(
        "uci",
        r#"
        case "$3" in
            spike.main.luci_release_channel) echo dev ;;
            spike.main.apply_release_channel) echo beta ;;
            spike.main.core_download_source) cat "$MOCK_ROOT/source" ;;
            spike.main.core_github_token) echo mock_secret ;;
            spike.main.mixed_port) echo 4567 ;;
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
        while [ "$1" != --output ]; do
            if [ "$1" = --write-out ] && [ "$2" = '%{http_connect}' ]; then
                write_connect=yes
            fi
            shift
        done
        case "$3" in
            */spike/releases\?*) name=spike ;;
            */luci-app-spike/releases\?*) name=luci-app-spike ;;
            *) exit 1 ;;
        esac
        case "$config" in
            *'proxy = "http://127.0.0.1:6152"'*'proxy-user = "mock-user:mock-pass"'*)
                echo proxy >> "$MOCK_ROOT/log"
                if [ -f "$MOCK_ROOT/transport-error" ]; then
                    if [ "${write_connect:-}" = yes ] && [ -f "$MOCK_ROOT/connect" ]; then
                        cat "$MOCK_ROOT/connect"
                    fi
                    echo partial > "$2"; exit "$(cat "$MOCK_ROOT/transport-error")"
                fi ;;
            *'proxy = "http://[::1]:6152"'*'proxy-user = "mock-user:mock-pass"'*) echo ipv6 >> "$MOCK_ROOT/log" ;;
            *'proxy-user'*) exit 1 ;;
            *'proxy = ""'*'noproxy = "*"'*) echo direct >> "$MOCK_ROOT/log" ;;
            *) exit 1 ;;
        esac
        cp "$MOCK_ROOT/$name" "$2"
    "#,
    );
    f
}

#[test]
fn update_proxy_must_match_the_managed_generation_listener_and_socket() {
    for case in ["wrong-owner", "generation", "lan-only", "ipv6"] {
        let f = updates_fixture();
        let proc = f.path("proc/42424");
        let args = fs::read_to_string(proc.join("cmdline")).unwrap();
        match case {
            "wrong-owner" => fs::remove_file(proc.join("fd/5")).unwrap(),
            "generation" => fs::write(
                proc.join("cmdline"),
                args.replace("mock-generation", "mock-other"),
            )
            .unwrap(),
            "lan-only" => {
                fs::write(proc.join("cmdline"), args.replace("0.0.0.0", "192.0.2.1")).unwrap()
            }
            _ => {
                fs::write(proc.join("cmdline"), args.replace("0.0.0.0", "::")).unwrap();
                fs::write(
                    proc.join("net/tcp6"),
                    "mock-header\n 0: 00000000000000000000000000000000:1808 0 0A 0 0 0 0 0 49\n",
                )
                .unwrap();
            }
        }
        let op = submit(&f, "check-updates", None);
        let state = f.terminal(&op);
        assert_eq!(state["result"], "succeeded", "{state}");
        let expected = if case == "ipv6" {
            "ipv6\nipv6\n"
        } else {
            "direct\ndirect\n"
        };
        assert_eq!(bytes(&f, "log"), expected.as_bytes(), "{case}");
        if case != "ipv6" {
            fs::write(f.path("source"), "spike").unwrap();
            let op = submit(&f, "check-updates", None);
            assert_eq!(f.terminal(&op)["result"], "failed");
            assert_eq!(bytes(&f, "log"), expected.as_bytes());
        }
    }
}

#[test]
fn independent_discovery_uses_applied_proxy_then_direct_and_never_network_on_status() {
    let f = updates_fixture();
    fs::write(f.path("transport-error"), "7").unwrap();
    let op = submit(&f, "check-updates", None);
    let state = f.terminal(&op);
    assert_eq!(state["result"], "succeeded", "{state}");
    let data = f.reply(&["update-status"], 0);
    for key in ["core", "luci", "apply"] {
        assert_eq!(data[key]["available"], true, "{data}");
        assert_eq!(data[key]["notes"], "mock-notes");
    }
    assert_eq!(data["core"]["latest"], "0.2.0");
    assert_eq!(data["apply"]["latest"], "0.3.0-beta.1");
    assert_eq!(data["apply"]["channel"], "beta");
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
    assert_eq!(data["apply"]["failed"], true);
    assert_eq!(data["core"]["latest"], "");
    assert_eq!(data["luci"]["available"], true);
    assert_eq!(
        bytes(&f, "log"),
        b"proxy\ndirect\nproxy\ndirect\nproxy\nproxy\n"
    );
}

#[test]
fn a_mimalloc_engine_is_only_offered_mimalloc_builds() {
    let f = updates_fixture();
    f.script(
        "mock-binary",
        r#"
        case "$1" in
            --version) echo 'spike 0.1.0 (mock-old)' ;;
            api-info) echo '{"allocator":"mimalloc"}' ;;
            *) exit 2 ;;
        esac
    "#,
    );
    let mut both = release("spike", "0.1.5");
    let mut asset = both["assets"][1].clone();
    asset["name"] = json!(
        asset["name"]
            .as_str()
            .unwrap()
            .replace("-musl", "-musl-mimalloc")
    );
    asset["url"] = json!(asset["url"].as_str().unwrap().replace("/2", "/3"));
    both["assets"].as_array_mut().unwrap().push(asset);
    fs::write(
        f.path("spike"),
        json!([
            release("spike", "0.2.0"),
            both,
            release("spike", "0.3.0-beta.1")
        ])
        .to_string(),
    )
    .unwrap();
    let op = submit(&f, "check-updates", None);
    assert_eq!(f.terminal(&op)["result"], "succeeded");
    let data = f.reply(&["update-status"], 0);
    assert_eq!(data["core"]["latest"], "0.1.5");
    assert_eq!(data["apply"]["latest"], "0.3.0-beta.1");
}

#[test]
fn interrupted_check_keeps_the_cache_and_stops_before_direct_retry_or_next_product() {
    let f = updates_fixture();
    let first = submit(&f, "check-updates", None);
    assert_eq!(f.terminal(&first)["result"], "succeeded");
    let before = bytes(&f, "core-updates.json");
    f.script(
        "curl",
        r#"
        cat >/dev/null
        echo called >> "$MOCK_ROOT/interrupted"
        kill -TERM "$PPID"
        exit 7
    "#,
    );
    let op = submit(&f, "check-updates", None);
    assert_eq!(f.terminal(&op)["result"], "failed");
    assert_eq!(bytes(&f, "core-updates.json"), before);
    assert_eq!(bytes(&f, "interrupted"), b"called\n");
}

#[test]
fn auto_retries_connect_gateway_errors_but_never_origin_or_auth_errors() {
    for (source, connect, retry) in [
        ("auto", "502", true),
        ("auto", "503", true),
        ("auto", "504", true),
        ("auto", "200", false),
        ("auto", "403", false),
        ("auto", "407", false),
        ("auto", "", false),
        ("spike", "502", false),
    ] {
        let f = updates_fixture();
        fs::write(f.path("source"), source).unwrap();
        fs::write(f.path("transport-error"), "22").unwrap();
        fs::write(f.path("connect"), connect).unwrap();
        let op = submit(&f, "check-updates", None);
        let (result, log) = if retry {
            ("succeeded", "proxy\ndirect\nproxy\ndirect\n")
        } else {
            ("failed", "proxy\nproxy\n")
        };
        assert_eq!(f.terminal(&op)["result"], result, "{source} {connect}");
        assert_eq!(bytes(&f, "log"), log.as_bytes(), "{source} {connect}");
    }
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
