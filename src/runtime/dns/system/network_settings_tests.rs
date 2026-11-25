use super::*;
use crate::profile::SsidSetting;

fn config(body: &str, ipv6: bool) -> DnsConfig {
    let profile = crate::profile::parse_str(
        "[Host]\nstatic.example.test = 203.0.113.8\n[Rule]\nFINAL,DIRECT\n",
        &Default::default(),
    )
    .unwrap();
    let general = GeneralSettings {
        dns_server: Some("192.0.2.53".into()),
        encrypted_dns_server: Some("https://global.example.test/query".into()),
        ipv6,
        read_etc_hosts: false,
        encrypted_dns_skip_cert_verify: true,
        encrypted_dns_follow_outbound_mode: true,
        ..Default::default()
    };
    DnsConfig::from_general_with_network(
        &profile,
        &general,
        Some(&SsidSetting::parse(body).unwrap().overrides),
    )
    .unwrap()
}

#[test]
fn plain_override_keeps_global_encrypted_dns_unless_explicitly_disabled() {
    let cfg = config("TYPE:WIFI dns-server=198.51.100.53,system", false);
    assert_eq!(cfg.servers, vec!["198.51.100.53:53".parse().unwrap()]);
    assert!(cfg.use_system_resolvers);
    assert!(cfg.encrypted_configured);
    assert_eq!(
        cfg.encrypted,
        vec![EncryptedUpstream::Doh {
            url: "https://global.example.test/query".into()
        }]
    );
    assert_eq!(
        cfg.static_hosts["static.example.test"],
        vec!["203.0.113.8".parse::<IpAddr>().unwrap()]
    );
    assert!(!cfg.read_etc_hosts);
    assert!(cfg.skip_cert_verify);
    assert!(cfg.follow_outbound);
    let cfg = config(
        "TYPE:WIFI dns-server=198.51.100.53,encrypted-dns-server=off",
        false,
    );
    assert_eq!(cfg.servers, vec!["198.51.100.53:53".parse().unwrap()]);
    assert!(!cfg.use_system_resolvers);
    assert!(!cfg.encrypted_configured);
    assert!(cfg.encrypted.is_empty());
}

#[test]
fn off_without_plain_override_inherits_the_global_plain_servers() {
    let cfg = config("TYPE:WIFI encrypted-dns-server=off", false);
    assert_eq!(cfg.servers, vec!["192.0.2.53:53".parse().unwrap()]);
    assert!(!cfg.use_system_resolvers);
    assert!(!cfg.encrypted_configured);
    assert!(cfg.encrypted.is_empty());
}

#[test]
fn encrypted_override_preserves_quoted_url_commas_and_disables_global_endpoints() {
    let cfg = config(
        "TYPE:WIFI encrypted-dns-server=\"https://dns.example.test/query?mock=a,b\",tls://192.0.2.54,tcp://dns.example.test:5353",
        false,
    );
    assert_eq!(cfg.encrypted.len(), 3);
    assert_eq!(
        cfg.encrypted[0],
        EncryptedUpstream::Doh {
            url: "https://dns.example.test/query?mock=a,b".into()
        }
    );
    assert!(cfg.encrypted_configured);
    assert_eq!(cfg.servers, vec!["192.0.2.53:53".parse().unwrap()]);
}

#[test]
fn ipv6_filtering_uses_the_existing_global_gate() {
    let body = "TYPE:WIFI dns-server=192.0.2.53,2001:db8::53,encrypted-dns-server=off";
    assert_eq!(config(body, false).servers.len(), 1);
    assert_eq!(config(body, true).servers.len(), 2);
}

#[test]
fn unsupported_selected_encrypted_endpoint_fails_instead_of_using_the_global_dns() {
    let profile = crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
    let general = GeneralSettings::default();
    for endpoint in [
        "tls://dns.example.test/private?key=mock-secret",
        "https://dns.example.test/query#mock-secret",
    ] {
        let setting =
            SsidSetting::parse(&format!("TYPE:WIFI encrypted-dns-server={endpoint}")).unwrap();
        let error =
            DnsConfig::from_general_with_network(&profile, &general, Some(&setting.overrides))
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid per-network encrypted DNS endpoint"
        );
        assert!(!error.to_string().contains("mock-secret"));
    }
}

#[test]
fn global_dns_server_dedicated_transport_is_not_disabled_by_encrypted_off() {
    let profile = crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
    let general = GeneralSettings {
        dns_server: Some("tcp://dns.example.test:5353".into()),
        encrypted_dns_server: Some("https://global.example.test/query".into()),
        ..Default::default()
    };
    let setting = SsidSetting::parse("TYPE:WIFI encrypted-dns-server=off").unwrap();
    let cfg =
        DnsConfig::from_general_with_network(&profile, &general, Some(&setting.overrides)).unwrap();
    assert!(cfg.encrypted_configured);
    assert_eq!(
        cfg.encrypted,
        vec![EncryptedUpstream::Tcp {
            host: "dns.example.test".into(),
            port: 5353
        }]
    );
    assert_eq!(
        general.encrypted_dns_server.as_deref(),
        Some("https://global.example.test/query")
    );
}
