use super::http_dispatch::*;
use super::views::*;
use super::*;

#[cfg(test)]
mod connections_changes_tests {
    use super::*;
    use crate::runtime::stats::ConnectionLog;
    use crate::runtime::{ControlConnection, ControlConnectionsChanges, ControlHttpCaptureFilter};
    use std::collections::BTreeMap;

    /// What a front end holds after applying change responses.
    #[derive(Default)]
    struct Mirror {
        live: BTreeMap<u64, ControlConnection>,
        stats: BTreeMap<u64, (u64, u64)>,
        recent: Vec<ControlConnection>,
        cursor: Option<String>,
        resets: usize,
    }

    impl Mirror {
        async fn sync(&mut self, log: &ConnectionLog, filter: &ControlHttpCaptureFilter) {
            let changes = connections_changes(log, filter, self.cursor.as_deref()).await;
            self.apply(changes);
        }

        fn apply(&mut self, changes: ControlConnectionsChanges) {
            if changes.reset {
                self.resets += 1;
                self.live.clear();
                self.recent.clear();
            }
            for id in &changes.removed_live_ids {
                self.live.remove(id);
            }
            for connection in changes.live {
                self.live.insert(connection.id, connection);
            }
            self.stats = changes
                .live_stats
                .iter()
                .map(|stat| (stat.id, (stat.upload_bytes, stat.download_bytes)))
                .collect();
            self.live.retain(|id, _| self.stats.contains_key(id));
            let mut held: BTreeMap<u64, ControlConnection> = self
                .recent
                .drain(..)
                .chain(changes.recent)
                .map(|connection| (connection.id, connection))
                .collect();
            self.recent = changes
                .recent_ids
                .iter()
                .map(|id| held.remove(id).expect("recent id without a record"))
                .collect();
            self.cursor = Some(changes.cursor);
        }
    }

    /// Starts a connection that stays live until `log.finish` is called; the
    /// tracking handle is leaked because dropping it would finish the entry.
    async fn start(log: &Arc<ConnectionLog>, host: &str, kind: &str) -> u64 {
        let tracked = log
            .start(
                "127.0.0.1:1000".into(),
                host.into(),
                443,
                "DIRECT".into(),
                kind,
            )
            .await;
        let id = tracked.id();
        std::mem::forget(tracked);
        id
    }

    fn ids(connections: &[ControlConnection]) -> Vec<u64> {
        connections.iter().map(|connection| connection.id).collect()
    }

    async fn full(log: &ConnectionLog, filter: &ControlHttpCaptureFilter) -> (Vec<u64>, Vec<u64>) {
        let view = connections_view(log.snapshot_shared().await, filter, None);
        (ids(&view.live), ids(&view.recent))
    }

    #[tokio::test]
    async fn first_request_is_a_reset_with_complete_lists() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let live = start(&log, "a.test", "connect").await;
        let done = start(&log, "b.test", "connect").await;
        log.finish(done, true, None).await;

        let changes = connections_changes(&log, &filter, None).await;
        assert!(changes.reset);
        assert_eq!(ids(&changes.live), vec![live]);
        assert_eq!(ids(&changes.recent), vec![done]);
        assert_eq!(changes.recent_ids, vec![done]);
        assert!(changes.removed_live_ids.is_empty());
        assert_eq!(changes.live_stats.len(), 1);
        let legacy = connections_view(log.snapshot_shared().await, &filter, None);
        assert_eq!(changes.revision, legacy.sequence);
    }

    #[tokio::test]
    async fn unchanged_log_returns_an_empty_delta_with_fresh_counters() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let tracked = log
            .start(
                "127.0.0.1:1000".into(),
                "a.test".into(),
                443,
                "DIRECT".into(),
                "connect",
            )
            .await;
        let first = connections_changes(&log, &filter, None).await;
        tracked.activity_marker().add_download_bytes(512);

        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert!(delta.live.is_empty() && delta.recent.is_empty());
        assert!(delta.removed_live_ids.is_empty());
        assert_eq!(delta.cursor, first.cursor);
        assert_eq!(delta.live_stats[0].download_bytes, 512);
    }

    #[tokio::test]
    async fn updates_report_only_the_connection_that_changed() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let quiet = start(&log, "a.test", "connect").await;
        let busy = start(&log, "b.test", "connect").await;
        let first = connections_changes(&log, &filter, None).await;

        log.record_http_request(busy, "GET".into(), "http://b.test/".into())
            .await;
        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert_eq!(ids(&delta.live), vec![busy]);
        assert_eq!(delta.live[0].http.as_ref().unwrap().method, "GET");
        assert_eq!(delta.live_stats.len(), 2);
        assert!(delta.revision > first.revision);
        assert_ne!(quiet, busy);
    }

    #[tokio::test]
    async fn finished_connections_leave_live_and_enter_recent() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let id = start(&log, "a.test", "connect").await;
        let first = connections_changes(&log, &filter, None).await;
        log.finish(id, true, None).await;

        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert_eq!(delta.removed_live_ids, vec![id]);
        assert!(delta.live.is_empty() && delta.live_stats.is_empty());
        assert_eq!(ids(&delta.recent), vec![id]);
        assert_eq!(delta.recent_ids, vec![id]);
    }

    #[tokio::test]
    async fn recent_evictions_show_up_in_recent_ids() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let mut mirror = Mirror::default();
        let mut all = Vec::new();
        for index in 0..20 {
            let id = start(&log, &format!("h{index}.test"), "connect").await;
            log.finish(id, true, None).await;
            all.push(id);
            mirror.sync(&log, &filter).await;
        }
        assert_eq!(mirror.resets, 1);
        assert_eq!(ids(&mirror.recent), full(&log, &filter).await.1);
        assert_eq!(mirror.recent.len(), 16);
        assert!(!ids(&mirror.recent).contains(&all[0]));
    }

    #[tokio::test]
    async fn unusable_cursors_fall_back_to_full_lists() {
        let log = ConnectionLog::new(16);
        let other = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let id = start(&log, "a.test", "connect").await;
        let foreign = connections_changes(&other, &filter, None).await.cursor;
        let current = connections_changes(&log, &filter, None).await.cursor;
        let mut parts = current.split('-').map(str::to_owned).collect::<Vec<_>>();
        parts[1] = "999".into();
        let future = parts.join("-");

        for cursor in [foreign.as_str(), future.as_str(), "garbage", "1-2", ""] {
            let changes = connections_changes(&log, &filter, Some(cursor)).await;
            assert!(changes.reset, "cursor {cursor:?}");
            assert_eq!(ids(&changes.live), vec![id], "cursor {cursor:?}");
        }
    }

    #[tokio::test]
    async fn recent_visibility_follows_filter_changes_evictions_and_out_of_order_reads() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter {
            mode: crate::runtime::ControlHttpCaptureFilterMode::Wildcard,
            keywords: vec!["mock-?.example.test".into()],
            ..Default::default()
        };
        let mut expected = Vec::new();
        let mut cursor = None;
        let mut earlier = None;
        for id in 0..24 {
            let host = format!("mock-{id}.example.test");
            let connection = log
                .start(
                    "192.0.2.1:1234".into(),
                    host,
                    443,
                    "DIRECT".into(),
                    "connect",
                )
                .await;
            log.finish(connection.id(), true, None).await;
            if id < 10 {
                expected.insert(0, connection.id());
            } else if id >= 16 {
                expected.pop();
            }
            let delta = connections_changes(&log, &filter, cursor.as_deref()).await;
            assert_eq!(delta.recent_ids, expected);
            assert_eq!(delta.recent.len(), usize::from(id < 10));
            cursor = Some(delta.cursor);
            if id == 4 {
                earlier = Some(log.snapshot_shared().await);
            }
        }
        let snapshot = log.snapshot_shared().await;
        let visible = || {
            snapshot
                .recent_filter
                .evaluate(&filter, snapshot.finished, &snapshot.recent)
        };
        assert!(Arc::ptr_eq(&visible(), &visible()));
        let old = connections_view(earlier.unwrap(), &filter, None);
        assert_eq!(old.recent.len(), 5);
        let unchanged = connections_changes(&log, &filter, cursor.as_deref()).await;
        assert_eq!(unchanged.recent_ids, expected);
        assert!(unchanged.recent.is_empty());
        let open = ControlHttpCaptureFilter::default();
        let widened = connections_changes(&log, &open, Some(&unchanged.cursor)).await;
        assert!(widened.reset);
        assert_eq!(widened.recent_ids.len(), 16);
        let narrowed = connections_changes(&log, &filter, Some(&widened.cursor)).await;
        assert!(narrowed.reset);
        assert_eq!(ids(&narrowed.recent), expected);
    }

    #[tokio::test]
    async fn cached_history_keeps_each_readers_cursor_and_rechecks_live_connections() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter {
            hide_udp: true,
            ..Default::default()
        };
        let a = start(&log, "a.example.test", "connect").await;
        let b = start(&log, "b.example.test", "connect").await;
        let hidden = start(&log, "c.example.test", "udp").await;
        let oldest = connections_changes(&log, &filter, None).await;
        log.finish(b, true, None).await;
        let middle = connections_changes(&log, &filter, Some(&oldest.cursor)).await;
        log.finish(hidden, true, None).await;
        log.finish(a, true, None).await;
        let latest = connections_changes(&log, &filter, None).await;
        assert_eq!(latest.recent_ids, [a, b]);
        let slow = connections_changes(&log, &filter, Some(&oldest.cursor)).await;
        assert_eq!(ids(&slow.recent), [a, b]);
        assert_eq!(slow.removed_live_ids, [a, b, hidden]);
        let fast = connections_changes(&log, &filter, Some(&middle.cursor)).await;
        assert_eq!(ids(&fast.recent), [a]);
        assert_eq!(fast.recent_ids, [a, b]);
        assert_eq!(fast.removed_live_ids, [a, hidden]);
        let live = start(&log, "live.example.test", "connect").await;
        let delta = connections_changes(&log, &filter, Some(&latest.cursor)).await;
        assert_eq!(ids(&delta.live), [live]);
        assert!(delta.recent.is_empty() && delta.removed_live_ids.is_empty());
        assert_eq!(delta.recent_ids, [a, b]);
    }

    #[tokio::test]
    async fn changing_the_memory_filter_invalidates_cursors() {
        let log = ConnectionLog::new(16);
        let open = ControlHttpCaptureFilter::default();
        let tcp = start(&log, "a.test", "connect").await;
        let udp = start(&log, "b.test", "udp").await;
        let first = connections_changes(&log, &open, None).await;
        assert_eq!(ids(&first.live), vec![tcp, udp]);

        let hide_udp = ControlHttpCaptureFilter {
            hide_udp: true,
            ..Default::default()
        };
        let narrowed = connections_changes(&log, &hide_udp, Some(&first.cursor)).await;
        assert!(narrowed.reset);
        assert_eq!(ids(&narrowed.live), vec![tcp]);
    }

    #[tokio::test]
    async fn a_connection_that_starts_passing_the_filter_is_sent_as_an_update() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter {
            only_http: true,
            ..Default::default()
        };
        let id = start(&log, "a.test", "connect").await;
        let first = connections_changes(&log, &filter, None).await;
        assert!(first.live.is_empty() && first.live_stats.is_empty());

        log.record_http_request(id, "GET".into(), "http://a.test/".into())
            .await;
        let delta = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!delta.reset);
        assert_eq!(ids(&delta.live), vec![id]);
    }

    #[tokio::test]
    async fn cursors_older_than_the_removal_history_reset() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let first = connections_changes(&log, &filter, None).await;
        let kept = start(&log, "a.test", "connect").await;
        let mid = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(!mid.reset);
        for _ in 0..4100 {
            let id = start(&log, "b.test", "connect").await;
            log.finish(id, true, None).await;
        }
        let stale = connections_changes(&log, &filter, Some(&first.cursor)).await;
        assert!(stale.reset);
        assert_eq!(ids(&stale.live), vec![kept]);
        let fresh = connections_changes(&log, &filter, Some(&mid.cursor)).await;
        assert!(fresh.reset);
        let current = connections_changes(&log, &filter, Some(&stale.cursor)).await;
        assert!(!current.reset);
    }

    #[tokio::test]
    async fn applying_deltas_matches_the_full_snapshot_and_legacy_cursor() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let mut mirror = Mirror::default();
        let mut legacy_cursor = None;
        let mut legacy_recent = Vec::<u64>::new();
        let mut open = Vec::new();
        for round in 0..30_u64 {
            open.push(start(&log, &format!("h{round}.test"), "connect").await);
            if round % 3 == 0 {
                log.record_http_request(open[0], "GET".into(), format!("http://h{round}.test/"))
                    .await;
            }
            if round % 2 == 1 {
                let id = open.remove(0);
                log.finish(id, round % 4 != 1, None).await;
            }
            mirror.sync(&log, &filter).await;

            let view = connections_view(log.snapshot_shared().await, &filter, None);
            assert_eq!(mirror.live.values().cloned().collect::<Vec<_>>(), {
                let mut live = view.live.clone();
                for connection in &mut live {
                    // Counters and durations are carried by the stats rows.
                    connection.duration_ms = mirror.live[&connection.id].duration_ms;
                }
                live
            });
            assert_eq!(ids(&mirror.recent), ids(&view.recent), "round {round}");

            // The older recent_after cursor keeps working beside the feed.
            let legacy = connections_view(
                log.snapshot_shared().await,
                &filter,
                legacy_cursor.as_deref(),
            );
            if let Some(order) = &legacy.recent_ids {
                legacy_recent.retain(|id| order.contains(id));
                for connection in &legacy.recent {
                    legacy_recent.insert(0, connection.id);
                }
                assert_eq!(&legacy_recent, order, "round {round}");
            } else {
                legacy_recent = ids(&legacy.recent);
            }
            legacy_cursor = legacy.recent_cursor;
        }
        assert_eq!(mirror.resets, 1);
    }
}

#[cfg(test)]
mod connections_view_tests {
    use super::*;
    use crate::runtime::ControlHttpCaptureFilter;
    use crate::runtime::stats::ConnectionLog;

    async fn finish(log: &Arc<ConnectionLog>, host: &str, kind: &str) -> u64 {
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                host.into(),
                443,
                "DIRECT".into(),
                kind,
            )
            .await;
        let id = connection.id();
        log.finish(id, true, None).await;
        id
    }

    fn ids(connections: &[crate::runtime::ControlConnection]) -> Vec<u64> {
        connections.iter().map(|connection| connection.id).collect()
    }

    #[tokio::test]
    async fn recent_cursor_returns_only_newly_finished_connections() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let first = finish(&log, "a.test", "connect").await;
        let full = connections_view(log.snapshot_shared().await, &filter, None);
        assert_eq!(ids(&full.recent), vec![first]);
        assert!(full.recent_ids.is_none());
        let cursor = full.recent_cursor.unwrap();

        let unchanged = connections_view(log.snapshot_shared().await, &filter, Some(&cursor));
        assert!(unchanged.recent.is_empty());
        assert_eq!(unchanged.recent_ids, Some(vec![first]));
        assert_eq!(unchanged.recent_cursor.as_deref(), Some(cursor.as_str()));

        let second = finish(&log, "b.test", "connect").await;
        let delta = connections_view(log.snapshot_shared().await, &filter, Some(&cursor));
        assert_eq!(ids(&delta.recent), vec![second]);
        assert_eq!(delta.recent_ids, Some(vec![second, first]));
    }

    #[tokio::test]
    async fn foreign_or_future_cursors_fall_back_to_full_recent() {
        let log = ConnectionLog::new(16);
        let other = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let id = finish(&log, "a.test", "connect").await;
        let foreign = connections_view(other.snapshot_shared().await, &filter, None)
            .recent_cursor
            .unwrap();
        let current = connections_view(log.snapshot_shared().await, &filter, None)
            .recent_cursor
            .unwrap();
        let (epoch, _) = current.split_once('-').unwrap();
        let future = format!("{epoch}-99");

        for cursor in [foreign.as_str(), future.as_str(), "garbage"] {
            let view = connections_view(log.snapshot_shared().await, &filter, Some(cursor));
            assert_eq!(ids(&view.recent), vec![id], "cursor {cursor}");
            assert!(view.recent_ids.is_none(), "cursor {cursor}");
        }
    }

    #[tokio::test]
    async fn recent_ids_follow_the_memory_filter() {
        let log = ConnectionLog::new(16);
        let tcp = finish(&log, "a.test", "connect").await;
        let cursor = connections_view(
            log.snapshot_shared().await,
            &ControlHttpCaptureFilter::default(),
            None,
        )
        .recent_cursor
        .unwrap();
        let udp = finish(&log, "b.test", "udp").await;
        let hide_udp = ControlHttpCaptureFilter {
            hide_udp: true,
            ..Default::default()
        };

        let view = connections_view(log.snapshot_shared().await, &hide_udp, Some(&cursor));
        assert!(view.recent.is_empty());
        assert_eq!(view.recent_ids, Some(vec![tcp]));
        let full = connections_view(log.snapshot_shared().await, &hide_udp, None);
        assert_eq!(ids(&full.recent), vec![tcp]);
        assert_ne!(udp, tcp);
    }

    async fn start_for(
        log: &Arc<ConnectionLog>,
        host: &str,
        process: Option<(&str, u32)>,
    ) -> crate::runtime::stats::TrackedConnection {
        let connection = log
            .start(
                "127.0.0.1:1000".into(),
                host.into(),
                443,
                "DIRECT".into(),
                "tun-tcp",
            )
            .await;
        let metadata = process.map(|(name, pid)| crate::runtime::ControlProcessMetadata {
            pid: Some(pid),
            uid: None,
            name: Some(name.into()),
            path: Some(format!("/mock/bin/{name}")),
            cgroup: None,
            container: None,
            lookup: "matched".into(),
        });
        log.set_process_metadata(connection.id(), metadata).await;
        connection
    }

    #[tokio::test]
    async fn processes_group_live_and_recent_connections() {
        let log = ConnectionLog::new(16);
        let filter = ControlHttpCaptureFilter::default();
        let first = start_for(&log, "a.test", Some(("mock-browser", 20))).await;
        log.finish(first.id(), true, None).await;
        let _live = start_for(&log, "b.test", Some(("mock-browser", 10))).await;
        let _other = start_for(&log, "c.test", Some(("mock-agent", 30))).await;
        let unknown = start_for(&log, "d.test", None).await;
        log.finish(unknown.id(), true, None).await;

        let view = processes_view(&log.snapshot_shared().await, &filter);
        let names = view
            .processes
            .iter()
            .map(|process| process.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["mock-agent", "mock-browser", "Unknown"]);
        let browser = &view.processes[1];
        assert_eq!(browser.path.as_deref(), Some("/mock/bin/mock-browser"));
        assert_eq!(browser.pids, vec![10, 20]);
        assert_eq!(browser.active_connections, 1);
        assert_eq!(browser.total_connections, 2);
        assert_eq!(view.processes[2].active_connections, 0);
        assert!(view.processes[2].pids.is_empty());
    }
}

#[cfg(test)]
mod profile_diff_tests {
    use super::*;

    fn profile(source: &str) -> crate::profile::Profile {
        crate::profile::parse_str(source, &crate::profile::ParseOptions::default()).unwrap()
    }

    #[test]
    fn reports_duplicate_line_removal_in_unified_diff() {
        let before =
            profile("[Rule]\nDOMAIN,a.test,DIRECT\nDOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT\n");
        let after = profile("[Rule]\nDOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT\n");
        let (changes, diff) = profile_comparison(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0]["op"], "remove");
        assert!(diff.starts_with("--- original\n+++ effective\n"));
        assert!(diff.contains("@@"));
        assert!(diff.contains("-DOMAIN,a.test,DIRECT"));
    }

    #[test]
    fn redacts_credentials_in_changes_and_context() {
        let before = profile(
            "[General]\nhttp-api = mock-secret@127.0.0.1:6170\n[Proxy]\nnode = http, 192.0.2.1, 8080, password=mock-pass\n[Rule]\nFINAL,DIRECT\n",
        );
        let after = profile(
            "[General]\nhttp-api = mock-secret@127.0.0.1:6170\nhttp-listen = mock-user:mock-pass@127.0.0.1:18080\n[Proxy]\nnode = http, 192.0.2.1, 8080, password=mock-pass\n[Rule]\nFINAL,DIRECT\n",
        );
        let (changes, diff) = profile_comparison(&before, &after);
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0]["text"],
            "http-listen = <redacted>@127.0.0.1:18080"
        );
        assert!(
            diff.contains(" http-api = <redacted>@127.0.0.1:6170"),
            "{diff}"
        );
        assert!(
            !diff.contains("mock-secret") && !diff.contains("mock-pass"),
            "{diff}"
        );
    }

    #[test]
    fn reports_reordered_lines_and_no_change() {
        let before = profile("[Rule]\nDOMAIN,a.test,DIRECT\nDOMAIN,b.test,DIRECT\n");
        let after = profile("[Rule]\nDOMAIN,b.test,DIRECT\nDOMAIN,a.test,DIRECT\n");
        let (changes, diff) = profile_comparison(&before, &after);
        assert!(!changes.is_empty());
        assert!(diff.contains("@@"));
        let (changes, diff) = profile_comparison(&before, &before);
        assert!(changes.is_empty());
        assert!(diff.is_empty());
    }
}

#[cfg(test)]
mod stun_server_tests {
    use super::*;

    #[test]
    fn unsupported_policy_tests_complete_with_supported_false() {
        let profile = crate::profile::parse_str(
            "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet\n\
             [Tailscale mock-tailnet]\nauth-key = mock-secret\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let engine = crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        );
        let error = engine
            .ensure_leaf_test_supported("Tailnet", crate::runtime::group::PolicyTestKind::NatType)
            .unwrap_err();
        assert_eq!(
            policy_test_error_value(7, "Tailnet", &error),
            serde_json::json!({
                "ok": false,
                "supported": false,
                "revision": 7,
                "policy": "Tailnet",
                "code": "policy.tailscale_private_only",
                "error": "NAT type test is unavailable for `Tailnet`: Tailscale without an exit node only reaches tailnet peers",
            })
        );
        // Other failures stay request errors, preserving coded error details.
        let error = anyhow::anyhow!("unknown policy `missing`");
        assert_eq!(
            policy_test_error_value(7, "missing", &error),
            serde_json::json!({"ok": false, "error": "unknown policy `missing`"})
        );
        let coded = anyhow::Error::new(
            crate::runtime::user_error::UserError::new(
                &crate::runtime::user_error::codes::PROFILE_GROUP_MEMBER_UNAVAILABLE,
            )
            .arg("group", "Group-A")
            .arg("member", "missing"),
        );
        let coded_value = policy_test_error_value(7, "missing", &coded);
        assert_eq!(coded_value["ok"], false);
        assert_eq!(coded_value["code"], "profile.group_member_unavailable");
        assert_eq!(coded_value["args"]["group"], "Group-A");
        assert_eq!(coded_value["args"]["member"], "missing");
    }

    #[test]
    fn accepts_default_and_bracketed_ipv6_server() {
        assert_eq!(
            parse_stun_server(&serde_json::json!({})).unwrap(),
            (
                "stun.cloudflare.com:3478".into(),
                "stun.cloudflare.com".into(),
                3478
            )
        );
        assert_eq!(
            parse_stun_server(&serde_json::json!({"server":"[::1]:19302"})).unwrap(),
            ("[::1]:19302".into(), "::1".into(), 19302)
        );
    }

    #[test]
    fn rejects_stun_server_credentials_and_paths() {
        for server in [
            "user@host:3478",
            "host:3478/path",
            "host:3478?x=1",
            "host:0",
        ] {
            assert!(parse_stun_server(&serde_json::json!({"server":server})).is_err());
        }
    }
}
