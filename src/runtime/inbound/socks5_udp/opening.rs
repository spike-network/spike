//! SOCKS5 association sessions whose transport is still being opened.

use super::*;

/// Packets one opening session holds until its transport is ready.
pub(crate) const OPENING_QUEUE_MAX: usize = 16;
/// Bound on one transport open, so a stuck handshake cannot keep its queue
/// and session slot for the life of the association.
const OPENING_MAX_AGE: Duration = Duration::from_secs(30);

type OpenedUdpSession = (SessionKey, Result<UdpSessionHandle>);

/// Transports being opened for one association. Proxy handshakes run as
/// tasks, so the association worker keeps forwarding packets of established
/// sessions meanwhile. Packets for an opening session wait here, bounded, and
/// are sent in order once it is ready.
#[derive(Default)]
pub(crate) struct OpeningUdpSessions {
    queued: HashMap<SessionKey, OpeningUdpSession>,
    tasks: JoinSet<OpenedUdpSession>,
}

struct OpeningUdpSession {
    task: tokio::task::Id,
    packets: Vec<UdpSessionPacket>,
}

impl OpeningUdpSessions {
    pub(crate) fn len(&self) -> usize {
        self.queued.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(crate) fn contains(&self, key: &SessionKey) -> bool {
        self.queued.contains_key(key)
    }

    pub(crate) fn queue(&mut self, key: &SessionKey, packet: UdpSessionPacket) -> Result<()> {
        let opening = self
            .queued
            .get_mut(key)
            .context("UDP session is not opening")?;
        if opening.packets.len() >= OPENING_QUEUE_MAX {
            bail!("UDP session is still opening and its queue is full");
        }
        opening.packets.push(packet);
        Ok(())
    }

    pub(crate) fn spawn<F>(&mut self, key: SessionKey, first: UdpSessionPacket, open: F)
    where
        F: Future<Output = Result<UdpSessionHandle>> + Send + 'static,
    {
        let task_key = key.clone();
        let task = self
            .tasks
            .spawn(async move {
                let opened = tokio::time::timeout(OPENING_MAX_AGE, open)
                    .await
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!(
                            "UDP session open timed out after {OPENING_MAX_AGE:?}"
                        ))
                    });
                (task_key, opened)
            })
            .id();
        self.queued.insert(
            key,
            OpeningUdpSession {
                task,
                packets: vec![first],
            },
        );
    }

    /// The next finished open. Pending forever while nothing is opening.
    pub(crate) async fn join_next(&mut self) -> Result<OpenedUdpSession, tokio::task::JoinError> {
        match self.tasks.join_next().await {
            Some(joined) => joined,
            None => std::future::pending().await,
        }
    }

    /// Installs a finished open and sends its queued packets. A transport no
    /// cached route refers to any more, because the route changed while it
    /// was opening, is dropped as the retirement sweeps would have done.
    pub(crate) fn complete(
        &mut self,
        joined: Result<OpenedUdpSession, tokio::task::JoinError>,
        route_cache: &HashMap<(String, u16), CachedUdpRoute>,
        sessions: &mut HashMap<SessionKey, UdpSessionHandle>,
    ) {
        let (key, opened) = match joined {
            Ok(opened) => opened,
            Err(error) => {
                // Only the task knew its key.
                self.queued.retain(|_, opening| opening.task != error.id());
                debug!(error = %error, "socks5 udp session open task failed");
                return;
            }
        };
        let Some(opening) = self.queued.remove(&key) else {
            return;
        };
        let handle = match opened {
            Ok(handle) => handle,
            Err(error) => {
                debug!(
                    error = %error,
                    dropped = opening.packets.len(),
                    "socks5 udp packet drop"
                );
                return;
            }
        };
        if !route_cache
            .values()
            .any(|route| udp_session_key(key.client, route) == key)
        {
            debug!(
                dropped = opening.packets.len(),
                "socks5 udp session route changed while opening"
            );
            return;
        }
        for (host, port, payload) in opening.packets {
            match handle.try_send(host, port, payload) {
                Ok(true) => {}
                Ok(false) => {
                    debug!("dropping queued SOCKS5 UDP packet because the session queue is full");
                }
                Err(error) => {
                    debug!(error = %error, "socks5 udp packet drop");
                    break;
                }
            }
        }
        sessions.insert(key, handle);
    }
}
