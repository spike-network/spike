#![cfg(unix)]

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{ReadyMode, RunningSpike as SharedRunningSpike, TempRoot, spike_binary};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

struct RunningSpike {
    _inner: SharedRunningSpike,
    socket: PathBuf,
}

impl RunningSpike {
    fn start() -> Self {
        Self::start_with_databases(true)
    }

    fn start_with_databases(load_databases: bool) -> Self {
        let root = TempRoot::new("sgc");
        let socket = root.join("control.sock");
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/fixtures")
            .canonicalize()
            .unwrap();
        let geoip_db = if load_databases {
            fixtures.join("GeoLite2-Country-Test.mmdb")
        } else {
            root.join("missing-country.mmdb")
        };
        let asn_db = if load_databases {
            fixtures.join("GeoLite2-ASN-Test.mmdb")
        } else {
            root.join("missing-asn.mmdb")
        };
        let inner = SharedRunningSpike::builder("sgc")
            .root(root)
            .profile("[General]\nmixed-port = 0\n[Rule]\nFINAL,DIRECT\n")
            .listen(None)
            .mixed_port(Some(0))
            .no_api_port()
            .no_profile_watch()
            .api_socket(&socket)
            .env("SPIKE_GEOIP_DB", geoip_db)
            .env("SPIKE_ASN_DB", asn_db)
            .ready_mode(ReadyMode::UnixSocket)
            .start();
        Self {
            _inner: inner,
            socket,
        }
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        Command::new(spike_binary())
            .args(args)
            .arg("--socket")
            .arg(&self.socket)
            .output()
            .unwrap()
    }
}

#[test]
fn geoip_compat_api_matches_native_lookup_and_script_results() {
    let runtime = RunningSpike::start();
    let client = reqwest::blocking::Client::builder()
        .unix_socket(runtime.socket.as_path())
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let get = |path: &str| {
        let response = client
            .get(format!("http://localhost{path}"))
            .send()
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        serde_json::from_str::<Value>(&response.text().unwrap()).unwrap()
    };
    for (path, ip) in [
        ("/v1/geoip?ip=1.0.0.1", "1.0.0.1"),
        ("/geoip?ip=2.125.160.216", "2.125.160.216"),
        ("/v1/geoip?ip=2001%3Adb8%3A%3A7", "2001:db8::7"),
    ] {
        let native = runtime.cli(&["geoip", ip, "--raw"]);
        assert!(native.status.success());
        let native: Value = serde_json::from_slice(&native.stdout).unwrap();
        let expected = serde_json::json!({
            "address": native["ip"],
            "country": native["country_code"],
            "asn": native["asn"],
            "organization": native["organization"],
            "geoip-db-date": native["database_build_unix"],
            "asn-db-date": native["asn_database_build_unix"],
        });
        assert_eq!(get(path), expected);
    }
    assert_eq!(get("/v1/geoip?ip=1.0.0.1")["asn"], 15169);
    assert_eq!(get("/geoip?ip=2.125.160.216")["country"], "GB");
    let missing = get("/v1/geoip?ip=2001%3Adb8%3A%3A7");
    assert!(missing["country"].is_null());
    assert!(missing["asn"].is_null());
    assert!(missing["organization"].is_null());
    for path in [
        "/v1/geoip",
        "/geoip?ip=",
        "/v1/geoip?ip=geo.example.test",
        "/geoip?ip=127.0.0.1:1080",
    ] {
        let response = client
            .get(format!("http://localhost{path}"))
            .send()
            .unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{path}"
        );
        let value: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
        assert_eq!(value["ok"], false);
    }
    let code = "var result={}; $httpAPI('GET','/v1/geoip?ip=2.125.160.216',{},function(v){result.query=v; $httpAPI('GET','/geoip',{ip:'1.0.0.1'},function(v){result.body=v; $httpAPI('GET','/v1/geoip',{ip:'invalid'},function(v){result.invalid=v; $httpAPI('GET','/geoip',{},function(v){result.missing=v; $done(result);});});});});";
    let response = client
        .post("http://localhost/v1/scripting/evaluate")
        .header("Content-Type", "application/json")
        .body(serde_json::json!({"script_text":code}).to_string())
        .send()
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let value: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(value["ok"], true);
    assert_eq!(value["result"]["query"], get("/geoip?ip=2.125.160.216"));
    assert_eq!(value["result"]["body"], get("/v1/geoip?ip=1.0.0.1"));
    assert_eq!(value["result"]["invalid"]["ok"], false);
    assert_eq!(value["result"]["missing"]["ok"], false);
}

#[test]
fn geoip_compat_api_keeps_null_fields_without_databases() {
    let runtime = RunningSpike::start_with_databases(false);
    let client = reqwest::blocking::Client::builder()
        .unix_socket(runtime.socket.as_path())
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .get("http://localhost/v1/geoip?ip=203.0.113.7")
        .send()
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&response.text().unwrap()).unwrap(),
        serde_json::json!({
            "address":"203.0.113.7", "country":null, "asn":null, "organization":null, "geoip-db-date":null, "asn-db-date":null
        })
    );
}

#[test]
fn geoip_cli_reports_country_and_asn_from_active_runtime() {
    let runtime = RunningSpike::start();

    let asn = runtime.cli(&["geoip", "1.0.0.1", "--raw"]);
    assert!(
        asn.status.success(),
        "{}",
        String::from_utf8_lossy(&asn.stderr)
    );
    let asn: Value = serde_json::from_slice(&asn.stdout).unwrap();
    assert_eq!(asn["asn"], 15169);
    assert_eq!(asn["organization"], "Google Inc.");
    assert_eq!(asn["asn_database_type"], "GeoLite2-ASN");
    assert!(asn["asn_database_build_unix"].as_u64().is_some());

    let country = runtime.cli(&["geoip", "2.125.160.216"]);
    assert!(
        country.status.success(),
        "{}",
        String::from_utf8_lossy(&country.stderr)
    );
    let country = String::from_utf8(country.stdout).unwrap();
    assert!(country.contains("country: GB"));
    assert!(country.contains("database_build: "));
    assert!(country.contains("asn_database_build: "));

    let stop = runtime.cli(&["stop"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
}
