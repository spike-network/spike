//! Dashboard read paths, with setup and the initial cursor outside the timed loop.

use crate::profile::{ParseOptions, parse_str};
use crate::runtime::dns::{DnsConfig, DnsResolver};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::http_api::context::dns_cache_value;
use crate::runtime::stats::ConnectionLog;
use crate::runtime::{
    ControlConnectionsChanges, ControlHttpCaptureFilter, ControlHttpCaptureFilterMode,
};
use std::fmt::Write;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

pub fn dns_records(count: usize) -> impl Fn() -> Vec<u8> {
    let mut text = String::from("[General]\nread-etc-hosts = false\n[Host]\n");
    for id in (0..count).rev() {
        writeln!(text, "mock-{id:05}.example.test = 192.0.2.1").unwrap();
    }
    let profile = parse_str(
        &text,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let general = GeneralSettings::from_profile(&profile);
    let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
    let geoip = GeoDb::empty();
    let runtime = runtime();
    move || {
        let page = runtime.block_on(dns_cache_value(&dns, &geoip));
        serde_json::to_vec(&page).unwrap()
    }
}

pub fn connection_poll(
    count: usize,
    patterns: usize,
) -> impl Fn(bool) -> ControlConnectionsChanges {
    let runtime = runtime();
    let log = ConnectionLog::new(count);
    let mut filter = ControlHttpCaptureFilter::default();
    if patterns > 0 {
        filter.mode = ControlHttpCaptureFilterMode::Wildcard;
        filter.keywords = (1..patterns)
            .map(|id| format!("https://mock-{id:02}.example.test/*"))
            .collect();
        filter
            .keywords
            .push("https://mock-00.example.test/*".into());
    }
    let first = runtime.block_on(async {
        for id in 0..count {
            let host = format!("mock-{:02}.example.test", if id % 2 == 0 { 0 } else { 99 });
            let url = format!("https://{host}/mock-path/{id}?page=1");
            let connection = log
                .start("192.0.2.1:1234".into(), host, 443, "DIRECT".into(), "http")
                .await;
            log.record_http_request(connection.id(), "GET".into(), url)
                .await;
            log.finish(connection.id(), true, None).await;
        }
        super::connections_changes(&log, &filter, None).await
    });
    // Two clients see the same HTTP rows but their filters differ. Alternating
    // between their valid cursors forces a fresh decision for every record.
    let alternate = ControlHttpCaptureFilter {
        hide_udp: true,
        ..filter.clone()
    };
    let second = runtime.block_on(super::connections_changes(&log, &alternate, None));
    let use_alternate = std::cell::Cell::new(false);
    move |alternate_clients| {
        use_alternate.set(alternate_clients && !use_alternate.get());
        let (filter, cursor) = if use_alternate.get() {
            (&alternate, &second.cursor)
        } else {
            (&filter, &first.cursor)
        };
        runtime.block_on(super::connections_changes(&log, filter, Some(cursor)))
    }
}
