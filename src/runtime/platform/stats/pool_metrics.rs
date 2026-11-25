pub(crate) use spike_quic::session::{PoolFailure, PoolTelemetry, SessionPoolSnapshot};

static ANYTLS: PoolTelemetry = PoolTelemetry::new("anytls", 128, 16, true);
static H2_CONNECT: PoolTelemetry = PoolTelemetry::new("h2-connect", 128, 16, false);
static H3_CONNECT: PoolTelemetry = PoolTelemetry::new("h3-connect", 128, 16, true);
static HYSTERIA2_TCP: PoolTelemetry = PoolTelemetry::new("hysteria2-tcp", 128, 1, false);
static HYSTERIA2_UDP: PoolTelemetry = PoolTelemetry::new("hysteria2-udp", 128, 1, false);
static TUIC_TCP: PoolTelemetry = PoolTelemetry::new("tuic-tcp", 128, 1, false);
static TUIC_UDP: PoolTelemetry = PoolTelemetry::new("tuic-udp", 128, 1, false);
static SNELL_V6: PoolTelemetry = PoolTelemetry::new("snell-v6", 128, 8, true);
static SSH: PoolTelemetry = PoolTelemetry::new("ssh", 256, 1, false);
static TAILSCALE: PoolTelemetry = PoolTelemetry::new("tailscale", 64, 1, false);
static WIREGUARD: PoolTelemetry = PoolTelemetry::new("wireguard", 128, 1, false);
static DNS_DOQ: PoolTelemetry = PoolTelemetry::new("dns-doq", 128, 1, false);
static DNS_DOH3: PoolTelemetry = PoolTelemetry::new("dns-doh3", 128, 1, false);

pub(crate) fn telemetry(name: &'static str) -> &'static PoolTelemetry {
    match name {
        "anytls" => &ANYTLS,
        "h2-connect" => &H2_CONNECT,
        "h3-connect" => &H3_CONNECT,
        "hysteria2-tcp" => &HYSTERIA2_TCP,
        "hysteria2-udp" => &HYSTERIA2_UDP,
        "tuic-tcp" => &TUIC_TCP,
        "tuic-udp" => &TUIC_UDP,
        "snell-v6" => &SNELL_V6,
        "ssh" => &SSH,
        "tailscale" => &TAILSCALE,
        "wireguard" => &WIREGUARD,
        "dns-doq" => &DNS_DOQ,
        "dns-doh3" => &DNS_DOH3,
        _ => panic!("unregistered session pool telemetry: {name}"),
    }
}

pub(crate) fn snapshots() -> Vec<SessionPoolSnapshot> {
    [
        &ANYTLS,
        &H2_CONNECT,
        &H3_CONNECT,
        &HYSTERIA2_TCP,
        &HYSTERIA2_UDP,
        &TUIC_TCP,
        &TUIC_UDP,
        &SNELL_V6,
        &SSH,
        &TAILSCALE,
        &WIREGUARD,
        &DNS_DOQ,
        &DNS_DOH3,
    ]
    .into_iter()
    .map(PoolTelemetry::snapshot)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_is_fixed_unique_and_bounded() {
        let snapshots = snapshots();
        let mut names = snapshots.iter().map(|pool| pool.name).collect::<Vec<_>>();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), snapshots.len());
        assert!(snapshots.iter().all(|pool| {
            pool.max_keys > 0
                && pool.max_sessions_per_key > 0
                && pool.keys <= pool.max_keys
                && pool.sessions <= pool.max_keys * pool.max_sessions_per_key
        }));
    }
}
