use super::*;

pub(super) async fn control_event_stream(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut query = ControlEventQuery::parse(query.as_deref());
    query.apply_last_event_id(&headers);
    control_plane_stream(
        &state.plane,
        query.after,
        query.namespace.as_deref(),
        query.kind,
        ControlStreamMode::Events,
    )
}

/// Server-sent `refresh` events with `{"connections": n, "http_capture": n}`,
/// first the current values and then one per announced change. Separate from
/// the event journal: it has no ids, history or resume.
pub(super) async fn control_refresh_stream(State(state): State<ControlApiState>) -> Response {
    fn refresh_event(
        revisions: &crate::runtime::observability::refresh::RefreshRevisions,
    ) -> Result<SseEvent, Infallible> {
        Ok(SseEvent::default()
            .event("refresh")
            .data(serde_json::to_string(revisions).unwrap_or_else(|_| "{}".to_owned())))
    }
    let mut receiver = state.plane.refresh_changes();
    let first = refresh_event(&receiver.borrow_and_update());
    let live = stream::unfold(receiver, |mut receiver| async move {
        receiver.changed().await.ok()?;
        let event = refresh_event(&receiver.borrow_and_update());
        Some((event, receiver))
    });
    Sse::new(stream::iter([first]).chain(live))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}

pub(super) async fn control_log_stream(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut query = ControlEventQuery::parse(query.as_deref());
    query.apply_last_event_id(&headers);
    control_plane_stream(
        &state.plane,
        query.after,
        query.namespace.as_deref(),
        Some("log".to_string()),
        ControlStreamMode::Logs,
    )
}

#[derive(Clone, Copy)]
pub(super) enum ControlStreamMode {
    Events,
    Logs,
}

pub(super) struct ControlStreamState {
    receiver: tokio::sync::broadcast::Receiver<Arc<crate::runtime::RuntimeEvent>>,
    floor: u64,
    kind: Option<String>,
    mode: ControlStreamMode,
}

#[cfg(test)]
pub(super) fn control_stream(
    events: Arc<RuntimeEventLog>,
    after: u64,
    namespace: Option<&str>,
    kind: Option<String>,
    mode: ControlStreamMode,
) -> Response {
    let receiver = events.subscribe();
    let (after, reset) = events.resolve_cursor(after, namespace);
    let snapshot = events.stream_snapshot(after, MAX_CONTROL_EVENT_LIMIT, kind.as_deref());
    control_stream_response(
        receiver,
        after,
        reset,
        snapshot,
        events.namespace(),
        kind,
        mode,
    )
}

pub(super) fn control_plane_stream(
    plane: &ControlPlane,
    after: u64,
    namespace: Option<&str>,
    kind: Option<String>,
    mode: ControlStreamMode,
) -> Response {
    let (receiver, after, reset, snapshot, event_namespace) =
        plane.open_event_stream(after, namespace, kind.as_deref());
    control_stream_response(
        receiver,
        after,
        reset,
        snapshot,
        &event_namespace,
        kind,
        mode,
    )
}

pub(super) fn control_stream_response(
    receiver: tokio::sync::broadcast::Receiver<Arc<crate::runtime::RuntimeEvent>>,
    after: u64,
    reset: bool,
    snapshot: crate::runtime::ControlEvents,
    event_namespace: &str,
    kind: Option<String>,
    mode: ControlStreamMode,
) -> Response {
    let hello = Ok::<_, Infallible>(
        SseEvent::default().event("stream").data(
            serde_json::json!({
                "event_namespace": event_namespace,
                "resume_after": after,
                "sequence": snapshot.sequence,
                "reset": reset,
            })
            .to_string(),
        ),
    );
    let floor = after.max(snapshot.sequence);
    let gap = snapshot.truncated.then(|| {
        Ok::<_, Infallible>(
            SseEvent::default().event("gap").data(
                serde_json::json!({
                    "resume_after": after,
                    "oldest_sequence": snapshot.oldest_sequence,
                    "sequence": snapshot.sequence,
                    "reason": "history_evicted",
                })
                .to_string(),
            ),
        )
    });
    let backlog = snapshot
        .events
        .into_iter()
        .filter_map(move |event| sse_event(&event, mode))
        .map(Ok::<_, Infallible>);
    let live = stream::unfold(
        ControlStreamState {
            receiver,
            floor,
            kind,
            mode,
        },
        |mut state| async move {
            loop {
                match state.receiver.recv().await {
                    Ok(event) => {
                        if event.sequence() <= state.floor {
                            continue;
                        }
                        state.floor = event.sequence();
                        if state
                            .kind
                            .as_deref()
                            .is_some_and(|kind| event.kind() != kind)
                        {
                            continue;
                        }
                        if let Some(event) = sse_event(&event.control(), state.mode) {
                            return Some((Ok::<_, Infallible>(event), state));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                        let gap = SseEvent::default().event("gap").data(
                            serde_json::json!({
                                "missed": missed,
                                "resume_after": state.floor,
                            })
                            .to_string(),
                        );
                        return Some((Ok::<_, Infallible>(gap), state));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Sse::new(
        stream::iter([hello])
            .chain(stream::iter(gap))
            .chain(stream::iter(backlog))
            .chain(live),
    )
    .keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
    .into_response()
}

pub(super) fn sse_event(
    event: &crate::runtime::ControlEvent,
    mode: ControlStreamMode,
) -> Option<SseEvent> {
    let id = event.sequence.to_string();
    match mode {
        ControlStreamMode::Events => Some(
            SseEvent::default()
                .event(event.kind.clone())
                .id(id)
                .data(serde_json::to_string(event).ok()?),
        ),
        ControlStreamMode::Logs => {
            let entry = crate::runtime::observability::events::control_log_entry_from_event(event)?;
            Some(
                SseEvent::default()
                    .event("log")
                    .id(id)
                    .data(serde_json::to_string(&entry).ok()?),
            )
        }
    }
}
