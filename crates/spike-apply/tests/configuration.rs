//! Configuration transitions, Profile mutations and their recovery.
#![cfg(unix)]

mod common;

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use serde_json::{Value, json};

use common::*;

#[test]
fn configuration_transitions_publish_verified_snapshots_and_restart_applied_only() {
    let fixture = transaction_fixture();
    let preflight = fixture.reply(&["preflight"], 0);
    assert_eq!(preflight["ok"], true);
    assert_eq!(preflight["capture"], json!({"mode":"none"}));

    for (action, taken) in [
        ("apply", "none"),
        ("start", "start"),
        ("reload", "reload"),
        ("restart", "restart"),
        ("stop", "stop"),
    ] {
        let id = submit(&fixture, action, None);
        let state = fixture.terminal(&id);
        assert_eq!(state["result"], "succeeded", "{state}");
        assert_eq!(state["action_taken"], taken);
        assert!(!fixture.path("state/configuration-recovery").exists());
        if action == "restart" {
            let log = fs::read_to_string(fixture.path("init.log")).unwrap();
            assert!(log.lines().any(|line| line == "restart"), "{log}");
        }
    }
    let target = fixture.path("target");
    fs::create_dir(&target).unwrap();
    assert!(
        fixture
            .command(&["snapshot-read", target.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(
        fs::read(target.join("active.uci")).unwrap(),
        fs::read(fixture.path("spike.uci")).unwrap()
    );
    assert!(!fixture.path("running").exists());
}

#[test]
fn api_port_affects_startup_only_for_authenticated_loopback_tcp_control() {
    let fixture = transaction_fixture();
    fixture.script(
        "uci",
        r#"
        [ "$2" = get ]
        case "$3" in
            *.main.enabled) echo 1 ;;
            *.main.api_*) sed -n "s/^${3##*.}=//p" "${3%.main.*}" ;;
            *) exit 1 ;;
        esac
    "#,
    );
    let run = |settings: &str| {
        fs::write(fixture.path("spike.uci"), settings).unwrap();
        fixture.terminal(&submit(&fixture, "apply", None))
    };
    assert_eq!(run("api_tcp=0\napi_port=6153\n")["action_taken"], "start");
    assert_eq!(run("api_tcp=0\napi_port=6353\n")["action_taken"], "none");
    let settings = "api_tcp=1\napi_port=6353\napi_token=mock-secret\n";
    for bad in [
        "api_tcp=1\napi_port=6353\napi_listen=127.0.0.1\n",
        &format!("{settings}api_listen=0.0.0.0\n"),
    ] {
        let state = run(bad);
        assert_eq!(state["result"], "failed", "{state}");
        assert_eq!(state["action_taken"], "none");
        assert!(fixture.path("running").exists());
    }
    let state = run(&format!("{settings}api_listen=::1\n"));
    assert_eq!(state["result"], "succeeded", "{state}");
    assert_eq!(state["action_taken"], "restart");
}

#[test]
fn first_boot_doctor_replays_only_verified_runtime_inputs() {
    use sha2::{Digest, Sha256};
    let fixture = transaction_fixture();
    fs::write(fixture.path("running"), "").unwrap();
    fs::remove_file(fixture.path("spike.uci")).unwrap();
    let profile = fixture.path("etc/profiles/.spike-effective");
    let text = "[Rule]\nFINAL,DIRECT\n";
    fs::write(&profile, text).unwrap();
    let context = fixture.path("runtime/service-context.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&context).unwrap()).unwrap();
    state["startup_profile_sha256"] = hex::encode(Sha256::digest(text.as_bytes())).into();
    fs::write(&context, state.to_string()).unwrap();
    let process = fixture.path("proc/42424");
    fs::create_dir_all(&process).unwrap();
    fs::write(fixture.path("bin/mock-binary"), "mock").unwrap();
    std::os::unix::fs::symlink(fixture.path("bin/mock-binary"), process.join("exe")).unwrap();
    fs::write(
        process.join("environ"),
        b"SPIKE_PROXY_AUTH=mock-user:mock-pass\0SPIKE_API_TOKEN=mock-secret\0MOCK_UNUSED=unused\0",
    )
    .unwrap();
    fixture.script(
        "mock-ctl",
        r#"
        [ "$1" = doctor ]
        [ "$SPIKE_PROXY_AUTH" = mock-user:mock-pass ]
        [ "$SPIKE_API_TOKEN" = mock-secret ]
        [ -z "${MOCK_UNUSED:-}" ]
        printf '%s\n' "$*" > "$MOCK_ROOT/arguments"
        echo '{"ok":true}'
    "#,
    );
    for (generation, code) in [("wrong", 1), ("mock-generation", 0)] {
        fs::write(process.join("cmdline"), format!(
            "spike\0run\0--file\0{}\0--api-client-generation\0{generation}\0--mixed-port\x007000\0--api-port\x006153\0--wifi-access=true\0--tun\0",
            profile.display())).unwrap();
        let result = fixture.reply(&["doctor"], code);
        assert_eq!(result["ok"], code == 0);
        assert!(!result.to_string().contains("mock-secret"));
    }
    let args = fs::read_to_string(fixture.path("arguments")).unwrap();
    assert!(args.contains("--allow-listener-owner-pid 42424"));
    assert!(args.contains("--mixed-port 7000 --api-port 6153 --wifi-access=true"));
    assert!(
        !args.contains("--tun") && !args.contains("mock-secret") && !args.contains("mock-pass")
    );
    fs::write(&profile, "drift").unwrap();
    assert_eq!(fixture.reply(&["doctor"], 1)["ok"], false);
}

#[test]
fn doctor_uses_applied_arguments_and_only_trusts_the_managed_generation() {
    let fixture = transaction_fixture();
    fixture.script(
        "uci",
        r#"
        [ "$2" = get ]
        case "$3" in
            *.main.enabled) echo 1 ;;
            *.main.listen) echo 127.0.0.1 ;;
            *.main.mixed_port) cat "${3%.main.*}" ;;
            *.main.http_port) echo 6155 ;;
            *.main.socks_port) echo 6156 ;;
            *.main.wifi_access|*.main.api_tcp) echo 1 ;;
            *.main.wifi_http_port) echo 6157 ;;
            *.main.api_token) echo mock-secret ;;
            *.main.proxy_auth) echo mock-user:mock-pass ;;
            *) exit 1 ;;
        esac
    "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        if [ "$1" = doctor ]; then
            printf '%s\n' "$*" > "$MOCK_ROOT/arguments"
            [ "$SPIKE_PROXY_AUTH" = mock-user:mock-pass ]
            [ "$SPIKE_API_TOKEN" = mock-secret ]
        fi
        echo '{"ok":true}'
    "#,
    );
    fs::write(fixture.path("spike.uci"), "6152\n").unwrap();
    assert_eq!(
        fixture.reply(&["doctor"], 0)["configuration_source"],
        "candidate"
    );
    let state = fixture.terminal(&submit(&fixture, "apply", None));
    assert_eq!(state["result"], "succeeded", "{state}");
    fs::write(fixture.path("spike.uci"), "6789\n").unwrap();
    let proc = fixture.path("proc/42424");
    fs::create_dir_all(&proc).unwrap();
    fs::write(fixture.path("bin/mock-binary"), "mock").unwrap();
    std::os::unix::fs::symlink(fixture.path("bin/mock-binary"), proc.join("exe")).unwrap();
    for (generation, trusted) in [("mock-generation", true), ("other", false)] {
        fs::write(
            proc.join("cmdline"),
            format!(
                "spike\0run\0--file\0{}\0--api-client-generation\0{generation}\0",
                fixture.path("etc/profiles/.spike-effective").display()
            ),
        )
        .unwrap();
        assert_eq!(
            fixture.reply(&["doctor", "--gateway"], 0)["configuration_source"],
            "applied"
        );
        let args = fs::read_to_string(fixture.path("arguments")).unwrap();
        for arg in [
            "profiles/.spike-effective",
            "--listen 127.0.0.1",
            "--mixed-port 6152",
            "--http-port 6155",
            "--socks-port 6156",
            "--api-port 6153",
            "--api-listen 127.0.0.1",
            "--wifi-access=true",
            "--wifi-http-port 6157",
            "--gateway",
        ] {
            assert!(args.contains(arg), "{arg} missing from {args}");
        }
        assert_eq!(args.contains("--allow-listener-owner-pid 42424"), trusted);
        assert!(
            !args.contains("6789") && !args.contains("mock-secret") && !args.contains("mock-pass")
        );
    }
    fs::write(fixture.path("etc/profiles/.spike-effective"), "drift").unwrap();
    assert_eq!(fixture.reply(&["doctor"], 1)["ok"], false);
}

#[test]
fn standalone_preflight_uses_one_package_even_when_the_source_changes() {
    let fixture = transaction_fixture();
    fs::write(fixture.path("spike.uci"), "7432\n").unwrap();
    fixture.script(
        "mock-init",
        r#"
        [ "$1" = render_candidate ]
        [ "$(cat "$SPIKE_CANDIDATE_UCI")" = 7432 ]
        echo 7000 > "$SPIKE_CONFIG"
        printf '[Rule]\nFINAL,DIRECT\n' > "$2"
    "#,
    );
    fixture.script(
        "uci",
        r#"
        case "$3" in
            *.main.capture) echo tproxy ;;
            *.main.compat_strict) echo 1 ;;
            *.main.tproxy_port|*.main.mixed_port) cat "${3%.main.*}" ;;
            *) exit 1 ;;
        esac
    "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        printf '%s\n' "$*" >> "$MOCK_ROOT/trace"
        echo '{"ok":true}'
    "#,
    );
    assert_eq!(fixture.reply(&["preflight"], 0)["ok"], true);
    let args = fs::read_to_string(fixture.path("trace")).unwrap();
    for expected in ["--compat-strict", "--port 7432", "--mixed-port 7432"] {
        assert!(args.contains(expected), "{args}");
    }
    assert!(!args.contains("7000"));
    fs::remove_file(fixture.path("spike.uci")).unwrap();
    assert_eq!(fixture.reply(&["preflight"], 1)["failed_step"], "render");
}

#[test]
fn apply_uses_one_frozen_uci_for_render_preflight_start_and_snapshot() {
    let fixture = transaction_fixture();
    let original = b"mock-enabled=1\nmock-capture=tproxy\n";
    let newer = b"mock-enabled=0\nmock-capture=none\n";
    fs::write(fixture.path("spike.uci"), original).unwrap();
    fs::write(fixture.path("expected-uci"), original).unwrap();
    fs::write(fixture.path("newer-uci"), newer).unwrap();
    fixture.script(
        "uci",
        r#"
        [ "$2" = get ]
        case "$3" in
            *.main.enabled) key=mock-enabled ;;
            *.main.capture) key=mock-capture ;;
            *.main.compat_strict) key=compat-strict ;;
            *.main.gateway_enabled) key=gateway ;;
            *.main.tproxy_port) key=tproxy-port ;;
            *.main.gateway_interface) key=gateway-interface ;;
            *.main.gateway_client_cidr) key=gateway-cidr ;;
            *) exit 1 ;;
        esac
        case "$3" in
            /dev/fd/*|/proc/self/fd/*) input="${3%.main.*}" ;;
            *) input="$SPIKE_CONFIG" ;;
        esac
        case "$key" in
            mock-enabled|mock-capture) sed -n "s/^$key=//p" "$input" ;;
            *)
                grep -q '^mock-capture=tproxy$' "$input"
                case "$key" in
                    compat-strict|gateway) echo 1 ;;
                    tproxy-port) echo 7432 ;;
                    gateway-interface) echo mock-lan ;;
                    gateway-cidr) echo 192.0.2.0/24 ;;
                esac ;;
        esac
        "#,
    );
    fixture.script(
        "mock-init",
        r#"
        printf '%s\n' "$1" >> "$MOCK_ROOT/frozen-actions"
        cmp "$SPIKE_CANDIDATE_UCI" "$MOCK_ROOT/expected-uci"
        case "$1" in
            render_candidate)
                cp "$MOCK_ROOT/newer-uci" "$SPIKE_CONFIG"
                cp "$SPIKE_ETC/profiles/example.conf" "$2" ;;
            sync_subscriptions) : ;;
            start)
                [ "$SPIKE_STARTUP_CONFIG" = candidate ]
                cmp "$SPIKE_CANDIDATE_PROFILE" "$SPIKE_ETC/profiles/.spike-effective"
                : > "$MOCK_ROOT/running" ;;
            *) exit 1 ;;
        esac
        "#,
    );
    fixture.script(
        "mock-ctl",
        r#"
        printf '%s\n' "$*" >> "$MOCK_ROOT/frozen-preflight"
        printf '%s\n' '{"ok":true}'
        "#,
    );
    let operation = submit(&fixture, "apply", None);
    let result = fixture.terminal(&operation);
    assert_eq!(result["result"], "succeeded", "{result}");
    assert_eq!(bytes(&fixture, "spike.uci"), newer);
    assert_eq!(
        bytes(&fixture, "frozen-actions"),
        b"render_candidate\nsync_subscriptions\nstart\n"
    );
    let trace = fs::read_to_string(fixture.path("frozen-preflight")).unwrap();
    assert!(
        trace
            .lines()
            .any(|line| line.ends_with("--compat-strict --compat-partial warn"))
    );
    assert!(trace.lines().any(|line| {
        line.starts_with("tproxy-plan ")
            && line.ends_with(
                "--port 7432 --mode managed --dns-redirect-port 5353 --gateway-interface mock-lan --gateway-client-cidr 192.0.2.0/24",
            )
    }));
    assert!(trace.lines().any(|line| line.starts_with("doctor ")
        && line.ends_with("--startup-ensure-forwarding --gateway")));
    let readback = fixture.path("snapshot-readback");
    fs::create_dir(&readback).unwrap();
    assert!(
        fixture
            .command(&["snapshot-read", readback.to_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(fs::read(readback.join("active.uci")).unwrap(), original);
    assert_ne!(
        fs::read_to_string(readback.join("active.source.fingerprint"))
            .unwrap()
            .trim(),
        ""
    );
}

#[test]
fn only_gateway_startup_checks_can_plan_automatic_forwarding() {
    for (capture, gateway, automatic, planned) in [
        ("tun", "1", "1", true),
        ("tproxy", "1", "1", true),
        ("tun", "1", "0", false),
        ("tproxy", "0", "1", false),
        ("none", "1", "1", false),
    ] {
        let fixture = transaction_fixture();
        fixture.script(
            "uci",
            &format!(
                r#"
            [ "$2" = get ]
            case "$3" in
                *.main.enabled) echo 1 ;;
                *.main.capture) echo {capture} ;;
                *.main.gateway_enabled) echo {gateway} ;;
                *.main.ensure_forwarding) echo {automatic} ;;
                *) exit 1 ;;
            esac
        "#
            ),
        );
        fixture.script(
            "mock-ctl",
            r#"
            if [ "$1" = doctor ]; then
                printf '%s\n' "$*" > "$MOCK_ROOT/doctor-args"
            fi
            echo '{"ok":true}'
        "#,
        );
        let arguments = || fs::read_to_string(fixture.path("doctor-args")).unwrap();
        let result = fixture.terminal(&submit(&fixture, "apply", None));
        assert_eq!(result["result"], "succeeded", "{result}");
        let args = arguments();
        assert_eq!(
            args.contains("--startup-ensure-forwarding"),
            planned,
            "{args}"
        );
        assert_eq!(
            args.contains("--gateway"),
            gateway == "1" && capture != "none"
        );
        assert_eq!(
            fixture.reply(&["doctor"], 0)["configuration_source"],
            "applied"
        );
        assert!(!arguments().contains("--startup-ensure-forwarding"));
    }
}

#[test]
fn capture_conflicts_are_rejected_before_stopping_the_old_service() {
    for mode in ["tun", "tproxy"] {
        let fixture = transaction_fixture();
        assert_eq!(
            fixture.terminal(&submit(&fixture, "start", None))["result"],
            "succeeded"
        );
        fs::write(fixture.path("spike.uci"), mode).unwrap();
        fixture.script(
            "uci",
            r#"
            case "$3" in
                *.main.enabled|*.main.gateway_enabled) echo 1 ;;
                *.main.capture) cat "${3%.main.*}" ;;
                *.main.tun_auto_route) echo 0 ;;
                *.main.tproxy_port) echo 5353 ;;
                *) exit 1 ;;
            esac
        "#,
        );
        fixture.script(
            "mock-ctl",
            r#"
            case "$*" in
                "tproxy-plan "*"--port 5353 --mode managed --dns-redirect-port 5353"*) exit 1 ;;
            esac
            echo '{"ok":true}'
        "#,
        );
        let state = fixture.terminal(&submit(&fixture, "apply", None));
        assert_eq!(state["result"], "failed", "{mode}: {state}");
        assert_eq!(state["action_taken"], "none");
        assert!(fixture.path("running").exists());
        assert!(
            !fs::read_to_string(fixture.path("init.log"))
                .unwrap()
                .lines()
                .any(|line| line == "stop")
        );
    }
}

#[test]
fn snapshot_failure_reports_failed_stop_even_after_the_service_exits() {
    let fixture = transaction_fixture();
    let baseline = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
    let snapshot = bytes(&fixture, "state/active.snapshot");
    fixture.script(
        "mock-init",
        r#"
        case "$1" in
            render_candidate) cp "$SPIKE_ETC/profiles/example.conf" "$2" ;;
            sync_subscriptions) : ;;
            start)
                : > "$MOCK_ROOT/running"
                rm "$SPIKE_CANDIDATE_UCI" ;;
            stop)
                rm "$MOCK_ROOT/running"
                : > "$MOCK_ROOT/stop-failed"
                exit 1 ;;
            *) exit 1 ;;
        esac
        "#,
    );
    let id = submit(&fixture, "start", None);
    let result = fixture.terminal(&id);
    assert_eq!(result["phase"], "rollback_failed", "{result}");
    assert_eq!(result["result"], "failed");
    assert!(fixture.path("stop-failed").is_file());
    assert!(!fixture.path("running").exists());
    assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
    assert!(fixture.path("state/configuration-recovery").is_dir());
}

#[test]
fn snapshot_input_failures_keep_the_previous_archive_and_restore_the_effective_profile() {
    for previous_effective in [Some(b"[Rule]\nFINAL,DIRECT\n".as_slice()), None] {
        let fixture = transaction_fixture();
        let effective = fixture.path("etc/profiles/.spike-effective");
        if let Some(profile) = previous_effective {
            fs::write(&effective, profile).unwrap();
        }
        let id = submit(&fixture, "apply", None);
        assert_eq!(fixture.terminal(&id)["result"], "succeeded");
        let path = fixture.path("state/active.snapshot");
        let archive = fs::read(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        let saved = b"0\n# mock-new-saved\n";
        fs::write(fixture.path("spike.uci"), saved).unwrap();
        if previous_effective.is_some() {
            fs::write(fixture.path("fault"), "missing-input\n").unwrap();
        } else {
            fs::write(fixture.path("fault"), "symlink-module\n").unwrap();
        }
        fixture.script(
            "mock-init",
            r#"
            [ "$1" = sync_subscriptions ]
            case "$SPIKE_CANDIDATE_UCI" in
                */candidate-config/spike)
                    printf 'mock-uncommitted\n' > "$MOCK_ROOT/etc/profiles/.spike-effective"
                    case "$(cat "$MOCK_ROOT/fault")" in
                        missing-input) rm "$SPIKE_CANDIDATE_UCI" ;;
                        symlink-module)
                            ln -s "$MOCK_ROOT/fault" "$MOCK_ROOT/etc/.client-policy.current.sgmodule" ;;
                    esac
                    : > "$MOCK_ROOT/injected"
                    ;;
            esac
            "#,
        );

        let id = submit(&fixture, "apply", None);
        let status = fixture.terminal(&id);
        assert!(fixture.path("injected").is_file());
        assert_eq!(status["phase"], "rolled_back", "{status}");
        assert_eq!(status["action_taken"], "none");
        assert_eq!(fs::read(&path).unwrap(), archive);
        assert_eq!(fs::read(fixture.path("spike.uci")).unwrap(), saved);
        if let Some(profile) = previous_effective {
            assert_eq!(fs::read(&effective).unwrap(), profile);
        } else {
            assert!(!effective.exists());
        }
        assert!(!fixture.path("etc/.client-policy.current.sgmodule").exists());
        assert!(!fixture.path("state/configuration-recovery").exists());
        assert!(
            !fixture
                .path(&format!("operations/{id}/active-baseline"))
                .exists()
        );
    }
}

#[test]
fn malformed_publication_lease_keeps_the_previous_effective_profile() {
    for initialized in [false, true] {
        let fixture = Fixture::new();
        let publisher = fixture.path("etc/.spike-publication");
        fs::create_dir_all(publisher.join("writer.lock")).unwrap();
        if initialized {
            fs::write(publisher.join(".initialized"), "1\n").unwrap();
        }
        let original = b"[Rule]\nFINAL,DIRECT\n";
        let target = fixture.path("etc/profiles/.spike-effective");
        let candidate = fixture.path("candidate.conf");
        let module = fixture.path("mock-missing.sgmodule");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, original).unwrap();
        fs::write(&candidate, "[Rule]\nFINAL,REJECT\n").unwrap();
        let output = fixture.command(&[
            "client-policy-activate",
            candidate.to_str().unwrap(),
            module.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(fs::read(&target).unwrap(), original);
        assert_eq!(
            fs::read_dir(publisher).unwrap().count(),
            1 + usize::from(initialized)
        );
    }
}

#[test]
fn enabled_write_failures_leave_the_applied_snapshot_and_runtime_intact() {
    for action in ["start", "stop"] {
        for fault in ["set", "commit", "revert", "noop", "changes"] {
            let fixture = transaction_fixture();
            let running = action == "stop";
            let baseline = submit(&fixture, if running { "start" } else { "apply" }, None);
            assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
            let saved = bytes(&fixture, "spike.uci");
            let snapshot = bytes(&fixture, "state/active.snapshot");
            let actions = fs::read(fixture.path("init.log")).ok();
            fs::write(fixture.path("mock-fault"), fault).unwrap();
            fixture.script(
                "uci",
                r#"
                fault="$(cat "$MOCK_ROOT/mock-fault")"
                delta="$MOCK_ROOT/mock-delta"
                case "$2" in
                    set) [ "$fault" != set ]; printf '%s\n' "$3" > "$delta" ;;
                    commit) exit 1 ;;
                    revert)
                        [ "$fault" != revert ]
                        if [ "$fault" != noop ]; then rm -f "$delta"; fi ;;
                    changes)
                        [ "$fault" != changes ]
                        if [ -f "$delta" ]; then cat "$delta"; fi ;;
                    *) exit 1 ;;
                esac
                "#,
            );
            let id = submit(&fixture, action, None);
            let result = fixture.terminal(&id);
            assert_eq!(result["result"], "failed", "{action}/{fault}: {result}");
            assert_eq!(
                result["phase"],
                if matches!(fault, "revert" | "noop" | "changes") {
                    "rollback_failed"
                } else {
                    "rolled_back"
                },
                "{action}/{fault}: {result}"
            );
            assert_eq!(bytes(&fixture, "spike.uci"), saved);
            assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
            assert_eq!(fixture.path("running").exists(), running);
            assert_eq!(
                fixture.path("mock-delta").exists(),
                matches!(fault, "revert" | "noop")
            );
            if !matches!(fault, "revert" | "noop" | "changes") {
                let after = fs::read(fixture.path("init.log")).unwrap_or_default();
                assert!(after.starts_with(&actions.clone().unwrap_or_default()));
            }
        }
    }
}

#[test]
fn configuration_rollback_retains_saved_uci_and_previous_snapshot() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    let previous = fs::read(fixture.path("state/active.snapshot")).unwrap();
    fs::write(fixture.path("spike.uci"), "0\n# mock-new-saved\n").unwrap();
    fs::write(fixture.path("fail-sync"), "").unwrap();

    let id = submit(&fixture, "apply", None);
    let status = fixture.terminal(&id);
    assert_eq!(status["phase"], "rolled_back", "{status}");
    assert_eq!(
        fs::read(fixture.path("state/active.snapshot")).unwrap(),
        previous
    );
    assert_eq!(
        fs::read(fixture.path("spike.uci")).unwrap(),
        b"0\n# mock-new-saved\n"
    );
    assert!(!fixture.path("state/configuration-recovery").exists());
}

#[test]
fn reload_does_not_follow_a_replaced_runtime_generation() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    for (source, target) in [
        ("service-context.json", "new-context"),
        ("control.sock.client.json", "new-client"),
    ] {
        let data = fs::read_to_string(fixture.path(&format!("runtime/{source}"))).unwrap();
        let path = fixture.path(&format!("runtime/{target}"));
        fs::write(&path, data.replace("mock-generation", "mock-replacement")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(fixture.path("replace-runtime"), "").unwrap();
    let id = submit(&fixture, "reload", None);
    let state = fixture.terminal(&id);
    assert_eq!(state["phase"], "rollback_failed", "{state}");
    assert!(fixture.path("state/configuration-recovery").is_dir());
    let log = fs::read_to_string(fixture.path("api.log")).unwrap();
    assert!(
        !log.lines().any(|line| line == "POST /spike/reload"),
        "{log}"
    );
}

#[test]
fn startup_readiness_rejects_stale_gateway_and_process_evidence() {
    std::thread::scope(|scope| {
        for (capture, evidence, succeeds) in [
            ("tproxy", "ready", false),
            ("tproxy", "older mock.namespace", false),
            ("tproxy", "mock-generation", false),
            ("tproxy", "mock-generation mock.other", false),
            ("tproxy", "mock-generation mock.namespace", true),
            ("tproxy", "stopping", false),
            ("none", "stopping", false),
            ("tproxy", "process-changed", false),
            ("none", "process-changed", false),
        ] {
            scope.spawn(move || {
                let fixture = transaction_fixture();
                let context_path = fixture.path("runtime/service-context.json");
                let mut context: Value =
                    serde_json::from_slice(&fs::read(&context_path).unwrap()).unwrap();
                context["capture"] = json!(capture);
                context["gateway_enabled"] = json!("1");
                fs::write(context_path, context.to_string()).unwrap();
                let marker = fixture.path("runtime/gateway-guard.ready");
                let stopping = evidence == "stopping";
                let process_changed = evidence == "process-changed";
                let marker_value = if stopping || process_changed {
                    "mock-generation mock.namespace"
                } else {
                    evidence
                };
                fs::write(&marker, format!("{marker_value}\n")).unwrap();
                if stopping {
                    fs::write(fixture.path("runtime/service-stopping"), "").unwrap();
                }
                if process_changed {
                    let client_path = fixture.path("runtime/control.sock.client.json");
                    let mut client: Value =
                        serde_json::from_slice(&fs::read(client_path).unwrap()).unwrap();
                    client["event_namespace"] = json!("mock.respawn");
                    let next = fixture.path("runtime/next-client.json");
                    fs::write(&next, client.to_string()).unwrap();
                    fs::set_permissions(next, fs::Permissions::from_mode(0o600)).unwrap();
                }
                fixture.script("mock-api", r#"
                    test "$2" = /spike/ready
                    printf '%s\n' "$SPIKE_RUNTIME_NAMESPACE" >> "$MOCK_ROOT/ready-calls"
                    if [ -f "$MOCK_ROOT/runtime/next-client.json" ]; then
                        mv "$MOCK_ROOT/runtime/next-client.json" "$MOCK_ROOT/runtime/control.sock.client.json"
                        printf '%s\n' 'mock-generation mock.respawn' > "$SPIKE_GATEWAY_GUARD_READY"
                    elif [ "$SPIKE_RUNTIME_NAMESPACE" = mock.respawn ]; then
                        exit 1
                    fi
                    printf '%s\n' '{"ok":true,"status":"ready"}'
                "#);
                fixture.script(
                    "ubus",
                    r#"printf '%s\n' '{"spike":{"instances":{"spike":{"running":false,"exit_code":1}}}}'"#,
                );
                let submission = fixture
                    .prepare_command(&["submit", "start"])
                    .env("SPIKE_GATEWAY_GUARD_READY", marker)
                    .output()
                    .unwrap();
                assert!(submission.status.success(), "{submission:?}");
                let submission: Value = serde_json::from_slice(&submission.stdout).unwrap();
                let id = submission["operation_id"].as_str().unwrap();
                let outcome = fixture.terminal(id);
                assert_eq!(
                    outcome["result"],
                    if succeeds { "succeeded" } else { "failed" },
                    "{capture} {evidence}: {outcome}"
                );
                assert_eq!(fixture.path(&format!("operations/{id}/ready.json")).is_file(), succeeds);
                let calls = fixture.path("ready-calls");
                assert_eq!(calls.exists(), !stopping);
                if process_changed {
                    let calls = fs::read_to_string(calls).unwrap();
                    assert!(calls.starts_with("mock.namespace\n"));
                    assert!(calls.contains("mock.respawn\n"));
                }
            });
        }
    });
}

#[test]
fn profile_create_rejects_a_target_created_while_input_is_pending() {
    for exists in [false, true] {
        let fixture = transaction_fixture();
        let target = fixture.path("etc/profiles/mock.conf");
        assert!(!target.exists());
        let id = submit(&fixture, "profile-create", Some("mock.conf"));
        fixture.wait(&id, |state| state["phase"] == "awaiting_input");
        assert!(!target.exists());
        if exists {
            use std::io::Write;
            fs::File::create_new(&target)
                .unwrap()
                .write_all(b"# mock-other\n")
                .unwrap();
        }
        let dir = fixture.path(&format!("operations/{id}"));
        fs::write(dir.join("input.conf"), "# mock-new\n").unwrap();
        fs::write(dir.join("input.ready"), "").unwrap();
        let status = fixture.terminal(&id);
        if exists {
            assert_eq!(status["result"], "failed", "{status}");
            assert_eq!(fs::read(&target).unwrap(), b"# mock-other\n");
        } else {
            assert_eq!(status["result"], "succeeded", "{status}");
            assert_eq!(fs::read(&target).unwrap(), b"# mock-new\n");
        }
        assert!(!fixture.path("state/profile-recovery").exists());
        assert!(!fixture.path("init.log").exists());
    }
}

#[test]
fn profile_write_and_delete_leave_the_active_profile_untouched() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "profile-write", Some("mock.conf"));
    fixture.wait(&id, |state| state["phase"] == "awaiting_input");
    let directory = fixture.path(&format!("operations/{id}"));
    fs::write(directory.join("input.conf"), "# mock-new\n").unwrap();
    fs::write(directory.join("input.ready"), "").unwrap();
    let state = fixture.terminal(&id);
    assert_eq!(state["result"], "succeeded", "{state}");
    let target = fixture.path("etc/profiles/mock.conf");
    assert_eq!(fs::read(&target).unwrap(), b"# mock-new\n");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let id = submit(&fixture, "profile-delete", Some("example.conf"));
    let state = fixture.terminal(&id);
    assert_eq!(state["message"], "The active Profile cannot be deleted");
    let id = submit(&fixture, "profile-delete", Some("mock.conf"));
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    assert!(!target.exists());
    assert!(fixture.path("etc/profiles/example.conf").is_file());
    assert!(!fixture.path("state/profile-recovery").exists());
}

#[test]
fn signal_during_service_mutation_restores_the_precommit_configuration() {
    for (action, running) in [("start", false), ("stop", true), ("reload", true)] {
        let fixture = transaction_fixture();
        let baseline = submit(&fixture, if running { "start" } else { "apply" }, None);
        assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
        let snapshot = bytes(&fixture, "state/active.snapshot");
        let effective = fs::read(fixture.path("etc/profiles/.spike-effective")).ok();
        fs::write(fixture.path("fault-command"), action).unwrap();
        let interruption = r#"
            if [ ! -e "$MOCK_ROOT/signal-injected" ]; then
                : > "$MOCK_ROOT/signal-injected"
                kill -TERM "$(cat "$SPIKE_RUN/lock/pid")"
            fi
        "#;
        let init = fs::read_to_string(fixture.path("bin/mock-init")).unwrap();
        fs::write(
            fixture.path("bin/mock-init"),
            init + &format!(
                "\nif [ \"$1\" = \"$(cat \"$MOCK_ROOT/fault-command\")\" ]; then\n{interruption}\nfi\n"
            ),
        ).unwrap();
        let api = fs::read_to_string(fixture.path("bin/mock-api")).unwrap();
        fs::write(
            fixture.path("bin/mock-api"),
            api + &format!(
                "\nif [ \"$2\" = /spike/reload ] && [ \"$(cat \"$MOCK_ROOT/fault-command\")\" = reload ]; then\n{interruption}\nfi\n"
            ),
        ).unwrap();
        let id = submit(&fixture, action, None);
        let status = fixture.terminal(&id);
        assert!(fixture.path("signal-injected").is_file());
        assert_eq!(status["phase"], "rolled_back", "{action}: {status}");
        assert_eq!(status["result"], "failed");
        assert_eq!(fixture.path("running").exists(), running);
        assert_eq!(bytes(&fixture, "state/active.snapshot"), snapshot);
        assert_eq!(
            fs::read(fixture.path("etc/profiles/.spike-effective")).ok(),
            effective
        );
        assert!(!fixture.path("state/configuration-recovery").exists());
    }
}

#[test]
fn signal_after_snapshot_publication_keeps_the_committed_configuration() {
    for (action, initially_running, taken) in [
        ("apply", false, "none"),
        ("start", false, "start"),
        ("stop", true, "stop"),
        ("reload", true, "reload"),
    ] {
        let fixture = transaction_fixture();
        let baseline = submit(
            &fixture,
            if initially_running { "start" } else { "apply" },
            None,
        );
        assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
        let previous = bytes(&fixture, "state/active.snapshot");
        fixture.script(
            "sync",
            r#"
            : > "$MOCK_ROOT/snapshot-published"
            kill -TERM "$(cat "$SPIKE_RUN/lock/pid")"
            "#,
        );
        let operation = submit(&fixture, action, None);
        let result = fixture.terminal(&operation);
        assert!(fixture.path("snapshot-published").is_file());
        assert_eq!(result["phase"], "committed", "{action}: {result}");
        assert_eq!(result["result"], "succeeded");
        assert_eq!(result["action_taken"], taken);
        assert_eq!(
            fixture.path("running").exists(),
            matches!(action, "start" | "reload")
        );
        assert_ne!(bytes(&fixture, "state/active.snapshot"), previous);
        assert!(!fixture.path("state/configuration-recovery").exists());
        assert!(
            !fixture
                .path(&format!("operations/{operation}/active-baseline"))
                .exists()
        );
        let readback = fixture.path("readback");
        fs::create_dir(&readback).unwrap();
        assert!(
            fixture
                .command(&["snapshot-read", readback.to_str().unwrap()])
                .status
                .success()
        );
        assert_eq!(
            fs::read(readback.join("active.uci")).unwrap(),
            bytes(&fixture, "spike.uci")
        );
        let proof: Value =
            serde_json::from_slice(&fs::read(readback.join("active.operation.json")).unwrap())
                .unwrap();
        assert_eq!(proof["operation_id"], operation);
        assert_eq!(proof["result"], "succeeded");
    }
}

#[test]
fn published_snapshot_is_reconciled_without_replaying_the_transition() {
    let fixture = transaction_fixture();
    fixture.script("sync", "exit 1\n");
    let id = submit(&fixture, "start", None);
    let state = fixture.terminal(&id);
    assert_eq!(state["phase"], "finalize_failed", "{state}");
    assert!(fixture.path("running").is_file());
    let active = fs::read(fixture.path("state/active.snapshot")).unwrap();
    let init_log = fs::read(fixture.path("init.log")).unwrap();

    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["phase"], "recovery_failed");
    assert!(fixture.path("state/configuration-recovery").is_dir());
    fixture.script("sync", "exit 0\n");
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert_eq!(fixture.reply(&["status", &id], 0)["result"], "succeeded");
    assert_eq!(
        fs::read(fixture.path("state/active.snapshot")).unwrap(),
        active
    );
    assert_eq!(fs::read(fixture.path("init.log")).unwrap(), init_log);
    assert!(!fixture.path("state/configuration-recovery").exists());
}

#[test]
fn killed_worker_recovers_from_durable_intent_after_volatile_state_is_lost() {
    let fixture = transaction_fixture();
    let init = fixture.path("bin/mock-init");
    let body = fs::read_to_string(&init).unwrap();
    let old = "start|restart) : > \"$MOCK_ROOT/running\" ;;";
    let replacement = r#"
            start)
                [ -z "${SPIKE_APPLY_LEASE_FD:-}" ]
                sleep 15 </dev/null >/dev/null 2>&1 &
                echo "$!" > "$MOCK_ROOT/background-pid"
                : > "$MOCK_ROOT/running"
                : > "$MOCK_ROOT/start-entered"
                read -r _ < "$MOCK_ROOT/release-init" ;;
            restart) : > "$MOCK_ROOT/running" ;;
    "#;
    assert!(body.contains(old));
    fs::write(&init, body.replace(old, replacement)).unwrap();

    let fifo = fixture.path("release-init");
    let fifo_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: the fixture provides a NUL-terminated path in its private directory.
    assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
    let id = submit(&fixture, "start", None);
    fixture.wait(&id, |status| {
        status["phase"] == "restarting" && fixture.path("start-entered").is_file()
    });
    let pid = fs::read_to_string(fixture.path("lock/pid"))
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    // SAFETY: this is the dedicated worker from the fixture's private owner record.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    // The supervisor retains the lease until the orphaned init exits.
    assert_eq!(
        fixture.reply(&["submit", "config-recover"], 3)["operation_id"],
        id
    );
    fs::write(&fifo, b"release\n").unwrap();
    fixture.wait(&id, |state| state["phase"] == "interrupted");
    let background = fs::read_to_string(fixture.path("background-pid"))
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    assert!(background > 0);
    // SAFETY: this PID belongs to the dedicated background fixture process.
    assert_eq!(unsafe { libc::kill(background, 0) }, 0);
    // SAFETY: terminate only the background process spawned by this fixture.
    assert_eq!(unsafe { libc::kill(background, libc::SIGKILL) }, 0);
    assert!(
        fixture
            .path("state/configuration-recovery/runtime-intent")
            .is_file()
    );

    for name in ["operations", "lock"] {
        fs::remove_dir_all(fixture.path(name)).unwrap();
    }
    for name in ["current", "lifecycle.lock"] {
        fs::remove_file(fixture.path(name)).unwrap();
    }
    fs::write(
        fixture.path("spike.uci"),
        "1\n# mock-saved-after-interruption\n",
    )
    .unwrap();
    let abandoned = fixture.path("state/.spike-apply-stage-mock");
    fs::create_dir(&abandoned).unwrap();

    let recovery = submit(&fixture, "config-recover", None);
    let status = fixture.terminal(&recovery);
    assert_eq!(status["result"], "succeeded", "{status}");
    assert_eq!(status["action_taken"], "recover");
    assert_eq!(fixture.reply(&["status", &id], 0)["phase"], "rolled_back");
    assert!(!fixture.path("running").exists());
    assert_eq!(
        fs::read(fixture.path("spike.uci")).unwrap(),
        b"1\n# mock-saved-after-interruption\n"
    );
    assert!(!fixture.path("state/configuration-recovery").exists());
    assert!(!abandoned.exists());
}

#[test]
fn configuration_recovery_rejects_invalid_evidence_without_mutation() {
    let fixture = transaction_fixture();
    let baseline = submit(&fixture, "apply", None);
    assert_eq!(fixture.terminal(&baseline)["result"], "succeeded");
    let init = fixture.path("bin/mock-init");
    let script = fs::read_to_string(&init).unwrap();
    let original_start = "start|restart) : > \"$MOCK_ROOT/running\" ;;";
    assert!(script.contains(original_start));
    fs::write(
        &init,
        script.replace(
            original_start,
            r#"
            start)
                : > "$MOCK_ROOT/running"
                kill -KILL "$(cat "$SPIKE_RUN/lock/pid")" ;;
            restart) : > "$MOCK_ROOT/running" ;;
            "#,
        ),
    )
    .unwrap();
    let interrupted = submit(&fixture, "start", None);
    fixture.wait(&interrupted, |state| state["phase"] == "interrupted");
    let journal = fixture.path("state/configuration-recovery");
    assert!(journal.join("runtime-intent").is_file());
    let service_actions = bytes(&fixture, "init.log");
    let effective = bytes(&fixture, "etc/profiles/.spike-effective");
    let saved = bytes(&fixture, "spike.uci");
    let snapshot = fixture.path("state/active.snapshot");
    let original_snapshot = fs::read(&snapshot).unwrap();
    let assert_unchanged = || {
        assert_eq!(bytes(&fixture, "init.log"), service_actions);
        assert_eq!(bytes(&fixture, "etc/profiles/.spike-effective"), effective);
        assert_eq!(bytes(&fixture, "spike.uci"), saved);
        assert!(fixture.path("running").is_file());
        assert!(journal.is_dir());
    };

    let operations_before = fs::read_dir(fixture.path("operations")).unwrap().count();
    for action in ["apply", "start", "stop", "restart", "profile-delete"] {
        assert_eq!(
            fixture.reply(&["submit", action, "mock.conf"], 4)["recovery_required"],
            true
        );
    }
    assert_eq!(
        fs::read_dir(fixture.path("operations")).unwrap().count(),
        operations_before
    );
    let core_conflict = fixture.path("state/core/recovery");
    fs::create_dir_all(&core_conflict).unwrap();
    for action in [
        "apply",
        "reload",
        "restart",
        "config-recover",
        "capture-recover",
        "profile-recover",
    ] {
        let rejection = fixture.reply(&["submit", action], 4);
        assert_eq!(rejection["recovery_required"], true);
        assert!(
            rejection["error"]
                .as_str()
                .unwrap()
                .contains("core-rollback")
        );
    }
    assert_eq!(
        fs::read_dir(fixture.path("operations")).unwrap().count(),
        operations_before
    );
    assert_unchanged();
    fs::remove_dir(core_conflict).unwrap();

    let settled = journal.join("settled.json");
    let fifo = fixture.path("mock-completion-pipe");
    let raw = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: raw points into the test's private temporary directory.
    assert_eq!(unsafe { libc::mkfifo(raw.as_ptr(), 0o600) }, 0);
    for kind in ["fifo", "symlink", "directory"] {
        match kind {
            "fifo" => fs::rename(&fifo, &settled).unwrap(),
            "symlink" => std::os::unix::fs::symlink(&fifo, &settled).unwrap(),
            _ => fs::create_dir(&settled).unwrap(),
        }
        let mut status = fixture
            .prepare_command(&["status", &interrupted])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // The reply ends when status exits, so a blocked open never sends it.
        let mut stdout = status.stdout.take().unwrap();
        let (sent, reply) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).unwrap();
            let _ = sent.send(bytes);
        });
        let Ok(stdout) = reply.recv_timeout(std::time::Duration::from_secs(3)) else {
            status.kill().unwrap();
            status.wait().unwrap();
            panic!("status blocked on {kind} completion evidence");
        };
        assert!(status.wait().unwrap().success());
        assert_eq!(
            serde_json::from_slice::<Value>(&stdout).unwrap()["phase"],
            "interrupted"
        );
        assert_unchanged();
        match kind {
            "fifo" => fs::rename(&settled, &fifo).unwrap(),
            "symlink" => fs::remove_file(&settled).unwrap(),
            _ => fs::remove_dir(&settled).unwrap(),
        }
    }

    for (field, invalid) in [
        ("baseline/active.uci", "mock-corrupt"),
        ("action", "core-install"),
        ("started-at", "1:2"),
        ("operation-id", "../mock-outside"),
        ("profile-root", "/mock-invalid"),
        ("mutation-intent", "100-2"),
        ("version", "99"),
    ] {
        let path = journal.join(field);
        let original = fs::read(&path).unwrap();
        fs::write(&path, invalid).unwrap();
        let recovery = submit(&fixture, "config-recover", None);
        assert_eq!(
            fixture.terminal(&recovery)["phase"],
            "recovery_failed",
            "{field}"
        );
        assert_unchanged();
        fs::write(&path, original).unwrap();
    }

    let mut replaced_snapshot = original_snapshot.clone();
    replaced_snapshot.extend_from_slice(b"mock-new-generation");
    fs::write(&snapshot, &replaced_snapshot).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    let status = fixture.terminal(&recovery);
    assert_eq!(status["phase"], "recovery_failed", "{status}");
    assert_eq!(fs::read(&snapshot).unwrap(), replaced_snapshot);
    assert_unchanged();
    fs::write(&snapshot, original_snapshot).unwrap();

    let conflict = fixture.path("state/profile-recovery");
    fs::create_dir(&conflict).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["phase"], "recovery_failed");
    assert_unchanged();
    fs::remove_dir(&conflict).unwrap();
    let intent = journal.join("mutation-intent");
    let original_intent = fs::read(&intent).unwrap();
    fs::remove_file(&intent).unwrap();
    std::os::unix::fs::symlink(journal.join("operation-id"), &intent).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["phase"], "recovery_failed");
    assert_unchanged();
    fs::remove_file(&intent).unwrap();
    fs::write(intent, original_intent).unwrap();
    let recovery = submit(&fixture, "config-recover", None);
    assert_eq!(fixture.terminal(&recovery)["result"], "succeeded");
    assert!(!fixture.path("running").exists());
    assert!(!journal.exists());
}

#[test]
fn profile_recovery_reads_the_legacy_journal_and_keeps_the_source_outcome() {
    let fixture = transaction_fixture();
    let state = fixture.record("100-1", "running");
    let old = state_with(
        &state,
        json!({"action":"profile-write","action_taken":"none"}),
    );
    fs::write(&state, old.to_string()).unwrap();
    let target = fixture.path("etc/profiles/mock.conf");
    fs::write(&target, "# mock-replacement\n").unwrap();
    let recovery = fixture.path("state/profile-recovery");
    fs::create_dir_all(&recovery).unwrap();
    for (key, value) in [
        ("operation-id", "100-1"),
        ("profile-name", "mock.conf"),
        (
            "profile-root",
            fixture.path("etc/profiles").to_str().unwrap(),
        ),
        ("had-profile", "1"),
        ("runtime", "0"),
        ("was-running", "0"),
        ("mutation-intent", "100-1"),
        ("previous.conf", "# mock-previous\n"),
    ] {
        fs::write(recovery.join(key), value).unwrap();
    }

    fs::write(fixture.path("state/active.snapshot"), "mock-corrupt").unwrap();
    for (field, invalid) in [
        ("profile-name", "../mock-outside.conf"),
        ("mutation-intent", "symlink"),
        ("committed", "100-2"),
        ("restored", "mock-invalid"),
        ("restored", "directory"),
    ] {
        let path = recovery.join(field);
        let before = fs::read(&path).ok();
        if before.is_some() {
            fs::remove_file(&path).unwrap();
        }
        match invalid {
            "symlink" => std::os::unix::fs::symlink(recovery.join("mock-absent"), &path).unwrap(),
            "directory" => fs::create_dir(&path).unwrap(),
            _ => fs::write(&path, invalid).unwrap(),
        }
        let id = submit(&fixture, "profile-recover", None);
        assert_eq!(
            fixture.terminal(&id)["result"],
            "failed",
            "{field}/{invalid}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"# mock-replacement\n");
        assert_eq!(
            fs::read(recovery.join("previous.conf")).unwrap(),
            b"# mock-previous\n"
        );
        assert!(!fixture.path("init.log").exists());
        if invalid == "directory" {
            fs::remove_dir(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        if let Some(before) = before {
            fs::write(path, before).unwrap();
        }
    }
    let intent = recovery.join("mutation-intent");
    fs::remove_file(&intent).unwrap();
    fs::write(recovery.join("committed"), "100-1").unwrap();
    let id = submit(&fixture, "profile-recover", None);
    assert_eq!(fixture.terminal(&id)["result"], "failed");
    assert_eq!(fs::read(&target).unwrap(), b"# mock-replacement\n");
    fs::remove_file(recovery.join("committed")).unwrap();
    fs::write(intent, "100-1").unwrap();

    let id = submit(&fixture, "profile-recover", None);
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded", "{status}");
    assert_eq!(status["action_taken"], "recover");
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
    assert_eq!(fs::read(target).unwrap(), b"# mock-previous\n");
    assert!(!recovery.exists());
    let receipt = state.with_file_name("profile-outcome.json");
    assert_eq!(receipt.metadata().unwrap().mode() & 0o777, 0o600);
    let original: Value = serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
    for (field, invalid) in [
        ("operation_id", "100-2"),
        ("action", "profile-delete"),
        ("result", "running"),
    ] {
        let mut corrupted = original.clone();
        corrupted[field] = json!(invalid);
        fs::write(&receipt, corrupted.to_string()).unwrap();
        assert_eq!(
            fixture.reply(&["status", "100-1"], 0)["phase"],
            "interrupted"
        );
    }
    fs::write(&receipt, original.to_string()).unwrap();
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
}

#[test]
fn active_profile_write_rolls_back_the_profile_without_overwriting_saved_uci() {
    let fixture = transaction_fixture();
    let id = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&id)["result"], "succeeded");
    let profile = fixture.path("etc/profiles/example.conf");
    let applied = fs::read(&profile).unwrap();
    let snapshot = fs::read(fixture.path("state/active.snapshot")).unwrap();
    let saved = b"1\n# mock-new-saved\n";
    fs::write(fixture.path("spike.uci"), saved).unwrap();
    fs::write(fixture.path("fail-sync"), "").unwrap();

    let id = submit(&fixture, "profile-write", Some("example.conf"));
    fixture.wait(&id, |state| state["phase"] == "awaiting_input");
    let dir = fixture.path(&format!("operations/{id}"));
    fs::write(
        dir.join("input.conf"),
        "[Rule]\nDOMAIN,example.test,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(dir.join("input.ready"), "").unwrap();

    let status = fixture.terminal(&id);
    assert_eq!(status["phase"], "rolled_back", "{status}");
    assert_eq!(fs::read(&profile).unwrap(), applied);
    assert_eq!(
        fs::read(fixture.path("etc/profiles/.spike-effective")).unwrap(),
        applied
    );
    assert_eq!(
        fs::read(fixture.path("state/active.snapshot")).unwrap(),
        snapshot
    );
    assert_eq!(fs::read(fixture.path("spike.uci")).unwrap(), saved);
    assert!(!fixture.path("state/profile-recovery").exists());
}

#[test]
fn v1_configuration_recovery_restores_saved_uci_from_the_legacy_baseline() {
    use sha2::{Digest, Sha256};

    let fixture = transaction_fixture();
    let journal = fixture.path("state/configuration-recovery");
    let baseline = journal.join("baseline");
    fs::create_dir_all(&baseline).unwrap();
    let saved = b"0\n# mock-original-saved\n";
    fs::write(baseline.join("active.uci"), saved).unwrap();
    let hash = hex::encode(Sha256::digest(saved));
    let baseline_hash = hex::encode(Sha256::digest(format!("{hash}  active.uci\n")));
    let empty_hash = hex::encode(Sha256::digest(b"\n"));
    for (field, value) in [
        ("operation-id", "100-1".into()),
        ("action", "apply".into()),
        ("started-at", "1".into()),
        ("was-running", "0".into()),
        ("profile-root", fixture.path("etc").display().to_string()),
        (
            "config-path",
            fixture.path("spike.uci").display().to_string(),
        ),
        ("active-identity", format!("legacy:{empty_hash}")),
        ("baseline-identity", baseline_hash),
        ("mutation-intent", "100-1".into()),
    ] {
        fs::write(journal.join(field), value).unwrap();
    }

    let id = submit(&fixture, "config-recover", None);
    let status = fixture.terminal(&id);
    assert_eq!(status["result"], "succeeded", "{status}");
    assert_eq!(fs::read(fixture.path("spike.uci")).unwrap(), saved);
    assert_eq!(
        fixture.reply(&["status", "100-1"], 0)["phase"],
        "rolled_back"
    );
    assert!(!journal.exists());
}

#[test]
fn client_policy_collection_keeps_versions_while_readers_hold_the_store() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    fixture.script(
        "mock-binary",
        r#"printf '%s\n' '{"ok":true,"features":{"client_policy_read_lease":1}}'"#,
    );
    assert_eq!(fixture.command(&["client-policy-version"]).stdout, b"1\n");
    let root = fixture.path("etc/profiles");
    let module = fixture.path("mock.sgmodule");
    fs::create_dir_all(&root).unwrap();
    fs::write(&module, "# mock-unused\n").unwrap();
    let published = fixture.command(&[
        "client-policy-publish",
        module.to_str().unwrap(),
        root.to_str().unwrap(),
        "1",
    ]);
    assert!(published.status.success(), "{published:?}");
    let old_digest = String::from_utf8(published.stdout).unwrap();
    let store = root.join(".spike-client-policies-v1");
    let old = store.join(format!("{}.sgmodule", old_digest.trim()));
    let readers = File::open(store.join("readers.lock")).unwrap();
    // SAFETY: readers owns this open file description through the assertions.
    assert_eq!(
        unsafe { libc::flock(readers.as_raw_fd(), libc::LOCK_SH) },
        0
    );

    let digest = hex::encode(Sha256::digest(b"# mock-current\n"));
    let profile = fixture.path("mock.conf");
    fs::write(&module, "# mock-current\n").unwrap();
    fs::write(&profile, format!("# spike-client-policy-store-version: 1\n# spike-client-policy-sha256: {digest}\n[Module]\nSpike-LAN-Client-Policies-{digest} = .spike-client-policies-v1/{digest}.sgmodule\n")).unwrap();
    let activate = [
        "client-policy-activate",
        profile.to_str().unwrap(),
        module.to_str().unwrap(),
    ];
    assert!(fixture.command(&activate).status.success());
    assert!(old.exists());

    // A concurrent fork can retain the open file description until exec,
    // even though the original descriptor is close-on-exec.
    let inherited = readers.try_clone().unwrap();
    drop(readers);
    assert!(fixture.command(&activate).status.success());
    assert!(old.exists());

    // SAFETY: inherited still owns the fixture's shared lock description.
    assert_eq!(
        unsafe { libc::flock(inherited.as_raw_fd(), libc::LOCK_UN) },
        0
    );
    assert!(fixture.command(&activate).status.success());
    assert!(!old.exists());
    assert!(store.join(format!("{digest}.sgmodule")).exists());
}

#[test]
fn signal_during_wait_ready_completes_multi_poll_rollback() {
    let fixture = transaction_fixture();
    let initial = submit(&fixture, "start", None);
    assert_eq!(fixture.terminal(&initial)["result"], "succeeded");
    assert!(fixture.path("running").exists());

    // Modify the profile and report restart_required from reload preview so apply
    // enters restart -> waiting_ready, then require two readiness polls during rollback.
    fs::write(
        fixture.path("etc/profiles/example.conf"),
        "[Rule]\nDOMAIN,example.test,DIRECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    fixture.script(
        "mock-init",
        r#"
        printf '%s\n' "$*" >> "$MOCK_ROOT/init.log"
        case "$1" in
            render_candidate) cp "$MOCK_ROOT/etc/profiles/example.conf" "$2" ;;
            sync_subscriptions) : ;;
            start)
                : > "$MOCK_ROOT/running"
                : > "$MOCK_ROOT/candidate-started" ;;
            restart)
                : > "$MOCK_ROOT/running"
                : > "$MOCK_ROOT/rollback-started"
                printf '0\n' > "$MOCK_ROOT/rollback-polls" ;;
            stop) rm -f "$MOCK_ROOT/running" ;;
            *) exit 1 ;;
        esac
    "#,
    );
    fixture.script(
        "mock-api",
        r#"
        case "$2" in
            /spike/reload/preview)
                printf '%s\n' '{"ok":true,"restart_required":["mock"]}' ;;
            /spike/ready)
                if [ -f "$MOCK_ROOT/rollback-started" ]; then
                    count="$(cat "$MOCK_ROOT/rollback-polls")"
                    count=$((count + 1))
                    printf '%s\n' "$count" > "$MOCK_ROOT/rollback-polls"
                    if [ "$count" -lt 2 ]; then
                        exit 1
                    fi
                    printf '%s\n' '{"ok":true,"status":"ready"}'
                    exit 0
                fi
                if [ -f "$MOCK_ROOT/candidate-started" ]; then
                    exit 1
                fi
                printf '%s\n' '{"ok":true,"status":"ready"}' ;;
            *) exit 1 ;;
        esac
    "#,
    );

    let id = submit(&fixture, "apply", None);
    fixture.wait(&id, |state| state["phase"] == "waiting_ready");
    let pid: libc::pid_t = fs::read_to_string(fixture.path("lock/pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // SAFETY: pid belongs to the live worker process started by this test fixture.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);

    let terminal = fixture.terminal(&id);
    assert_eq!(terminal["phase"], "rolled_back", "{terminal}");
    assert_eq!(terminal["result"], "failed", "{terminal}");
    let polls: u32 = fs::read_to_string(fixture.path("rollback-polls"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        polls >= 2,
        "rollback should survive multiple readiness polls: {polls}"
    );
    assert!(!fixture.path("state/configuration-recovery").exists());
}

#[test]
fn fresh_router_profile_write_rolls_back_without_prior_snapshot_baseline() {
    let fixture = transaction_fixture();
    fs::write(fixture.path("spike.uci"), "1\n# mock-fresh-enabled\n").unwrap();
    let profile = fixture.path("etc/profiles/example.conf");
    let original = b"[Rule]\nFINAL,DIRECT\n";
    let updated = b"[Rule]\nDOMAIN,example.test,DIRECT\nFINAL,DIRECT\n";
    fs::write(&profile, original).unwrap();
    fs::write(fixture.path("fail-sync"), b"").unwrap();
    assert!(!fixture.path("state/active.snapshot").exists());

    let id = submit(&fixture, "profile-write", Some("example.conf"));
    fixture.wait(&id, |state| state["phase"] == "awaiting_input");
    let op_dir = fixture.path(&format!("operations/{id}"));
    fs::write(op_dir.join("input.conf"), updated).unwrap();
    fs::write(op_dir.join("input.ready"), b"1\n").unwrap();

    let terminal = fixture.terminal(&id);
    assert_eq!(terminal["phase"], "rolled_back", "{terminal}");
    assert_eq!(terminal["result"], "failed", "{terminal}");
    assert_eq!(fs::read(&profile).unwrap(), original);
    assert!(!fixture.path("state/profile-recovery").exists());
}

#[test]
fn apply_tracks_ruleset_siblings_root_fallback_and_external_dependencies() {
    let fixture = transaction_fixture();
    let profiles = fixture.path("etc/profiles");
    let parts = profiles.join("parts");
    fs::create_dir(&parts).unwrap();
    fs::write(
        profiles.join("example.conf"),
        "[Rule]\n#!include parts/mock.conf\n",
    )
    .unwrap();
    fs::write(
        parts.join("mock.conf"),
        "[Rule]\nRULE-SET,rules.list,DIRECT\n",
    )
    .unwrap();
    let fallback = profiles.join("rules.list");
    let sibling = parts.join("rules.list");
    fs::write(&fallback, "DOMAIN,example.test\n").unwrap();
    let apply = |action, expected| {
        let result = fixture.terminal(&submit(&fixture, action, None));
        assert_eq!(result["result"], "succeeded", "{result}");
        assert_eq!(result["action_taken"], expected, "{result}");
    };
    apply("start", "start");
    apply("apply", "none");
    fs::write(&sibling, "DOMAIN-SET,domains.list\n").unwrap();
    fs::write(parts.join("domains.list"), "example.test\n").unwrap();
    apply("apply", "reload");
    fs::write(&fallback, "DOMAIN,root.example.test\n").unwrap();
    apply("apply", "none");
    fs::write(parts.join("domains.list"), "mock.example.test\n").unwrap();
    apply("apply", "reload");
    fs::remove_file(&sibling).unwrap();
    apply("apply", "reload");

    let external = fixture.path("mock-external.list");
    fs::write(&external, "DOMAIN,example.test\n").unwrap();
    fs::write(
        parts.join("mock.conf"),
        format!("[Rule]\nRULE-SET,{},DIRECT\n", external.display()),
    )
    .unwrap();
    apply("apply", "reload");
    let before = fixture.command(&["source-fingerprint"]);
    assert!(before.status.success());
    fs::write(&external, "DOMAIN,mock.example.test\n").unwrap();
    let after = fixture.command(&["source-fingerprint"]);
    assert!(after.status.success());
    assert_ne!(before.stdout, after.stdout);
    apply("apply", "reload");
    // Even an identical stat cannot prove that all external children are unchanged.
    apply("apply", "reload");
}

#[test]
fn preflight_and_activation_resolve_the_same_nested_dependencies() {
    let fixture = transaction_fixture();
    let profiles = fixture.path("etc/profiles");
    fs::create_dir(profiles.join("parts")).unwrap();
    fs::write(
        profiles.join("example.conf"),
        "[Module] # mock\r\nmock = mock.sgmodule ; mock\r\n[Rule]\r\n#!include parts/rules.conf # mock\r\n",
    )
    .unwrap();
    fs::write(
        profiles.join("parts/rules.conf"),
        "#!include extra.conf // mock\r\n",
    )
    .unwrap();
    fs::write(profiles.join("parts/extra.conf"), "FINAL,DIRECT\n").unwrap();
    fs::write(profiles.join("mock.sgmodule"), "#!name=mock\n").unwrap();
    fs::write(fixture.path("etc/mock.sgmodule"), "mock-shadow").unwrap();
    fixture.script(
        "mock-ctl",
        r##"
        [ "$2" = "-f" ] || exit 1
        base=${3%/*}
        [ "$base" = "$SPIKE_ETC/profiles" ] || exit 1
        [ "$(head -n 1 "$base/mock.sgmodule")" = "#!name=mock" ] || exit 1
        [ "$(head -n 1 "$base/parts/extra.conf")" = "FINAL,DIRECT" ] || exit 1
        echo "$1" >> "$MOCK_ROOT/root-checks"
        printf '%s\n' '{"ok":true}'
    "##,
    );
    let operation = submit(&fixture, "start", None);
    let result = fixture.terminal(&operation);
    assert_eq!(result["result"], "succeeded", "{result}");
    assert!(fixture.path("root-checks").is_file());
    let apply = || fixture.terminal(&submit(&fixture, "apply", None));
    assert_eq!(apply()["action_taken"], "none");
    fs::write(
        profiles.join("parts/extra.conf"),
        "FINAL,DIRECT\n# mock-change\n",
    )
    .unwrap();
    let reloaded = apply();
    assert_eq!(reloaded["result"], "succeeded", "{reloaded}");
    assert_eq!(reloaded["action_taken"], "reload");
    fs::write(
        profiles.join("mock.sgmodule"),
        "#!name=mock\n# mock-change\n",
    )
    .unwrap();
    assert_eq!(apply()["action_taken"], "reload");
    assert_eq!(
        fs::read(profiles.join(".spike-effective")).unwrap(),
        fs::read(profiles.join("example.conf")).unwrap()
    );
    assert!(!fs::read_dir(profiles).unwrap().any(|file| {
        file.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".spike-check-")
    }));
}
