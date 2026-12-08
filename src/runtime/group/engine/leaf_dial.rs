//! Leaf transport dialing for TCP and HTTP proxy outbounds.

use super::super::*;

impl PolicyEngine {
    pub(super) async fn dial_http_leaf_transport(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        probe::resume_probe().await;
        let leaf_dial_opts =
            self.leaf_quic_dial_options(leaf, leaf.physical_dial_options(self.dial_options()));
        if !chain.last().is_some_and(|policy| policy == leaf_name) {
            if chain.iter().any(|policy| policy == leaf_name) {
                chain.push(leaf_name.to_string());
                bail!("policy chain cycle: {}", chain.join(" -> "));
            }
            chain.push(leaf_name.to_string());
        }
        if let Outbound::Http {
            server,
            port,
            username,
            password,
            always_use_connect: false,
            headers,
            ..
        } = &leaf.outbound
        {
            let headers = proxy_headers::parse_and_expand(headers.as_deref())?;
            let (transport, route_chain) = if let Some(underlying) = &leaf.underlying {
                let transport = self
                    .dial_inner(
                        underlying,
                        server,
                        *port,
                        chain.clone(),
                        DialContext::unresolved(dial_context.probe_resolver.clone()),
                    )
                    .await
                    .with_context(|| {
                        format!("underlying-proxy `{underlying}` to {server}:{port}")
                    })?;
                let route_chain = transport.outbound_policy_chain_or(&chain);
                (Some(transport), route_chain)
            } else {
                (None, chain.clone())
            };
            let stream = finish_outbound_route(
                outbound::dial_http_forward(&leaf.outbound, transport, leaf_dial_opts).await,
                leaf_name,
                route_chain,
            )?;
            return Ok(HttpDial {
                stream,
                forward: Some(HttpForwardMetadata {
                    username: username.clone(),
                    password: password.clone(),
                    headers,
                    proxy_target: dial_context.proxy_target,
                }),
            });
        }

        let stream = self
            .dial_leaf(
                leaf_name,
                leaf,
                target_host,
                target_port,
                chain,
                dial_context,
            )
            .await?;
        Ok(HttpDial {
            stream,
            forward: None,
        })
    }

    pub(super) async fn dial_leaf_transport(
        self: &Arc<Self>,
        policy: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        probe::resume_probe().await;
        let leaf_dial_opts = leaf.physical_dial_options(self.dial_options());
        let proxy_target = (!matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)))
            .then(|| dial_context.proxy_target.as_ref().map(ToString::to_string))
            .flatten();
        let target_host = proxy_target.as_deref().unwrap_or(target_host);
        if let Some(underlying) = &leaf.underlying {
            let server = match &leaf.outbound {
                outbound::Outbound::Hysteria2 { server, .. }
                | outbound::Outbound::Tuic { server, .. }
                | outbound::Outbound::H2Connect {
                    server, h3: true, ..
                }
                | outbound::Outbound::Masque { server, .. } => Some(server.as_str()),
                _ => None,
            };
            if let Some(server) = server {
                debug!(
                    %underlying,
                    proxy = %server,
                    "dial QUIC via datagram underlying-proxy"
                );
                let datagram = self
                    .open_policy_datagram(
                        underlying,
                        server,
                        chain.clone(),
                        crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                        leaf_dial_opts,
                        dial_context.probe_resolver.clone(),
                    )
                    .await
                    .with_context(|| {
                        format!("datagram underlying-proxy `{underlying}` to {server}")
                    })?;
                let reuse_scope = self.reusable_transport_scope(policy, Some(underlying.as_str()));
                return finish_outbound_route(
                    outbound::dial_with_datagram(
                        &leaf.outbound,
                        datagram,
                        target_host,
                        target_port,
                        leaf_dial_opts,
                        &reuse_scope,
                    )
                    .await,
                    policy,
                    chain,
                );
            }
        }
        if let Outbound::Ssh(config) = &leaf.outbound {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let transport_scope = format!(
                "{}:shadow={}",
                self.reusable_transport_scope(policy, underlying.as_deref()),
                shadow_tls
                    .as_ref()
                    .map_or(0, |config| config.version().as_u8())
            );
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::ssh::dial_ssh_reused(
                    transport_scope,
                    config,
                    target_host,
                    target_port,
                    leaf_dial_opts.timeout,
                    || async {
                        let transport = if let Some(underlying) = underlying.as_deref() {
                            self.dial_inner(
                                underlying,
                                &config.server,
                                config.port,
                                chain.clone(),
                                DialContext::unresolved(dial_context.probe_resolver.clone()),
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "underlying-proxy `{underlying}` to {}:{}",
                                    config.server, config.port
                                )
                            })?
                        } else {
                            AnyStream::new(
                                crate::runtime::outbound::tcp_connect(
                                    &config.server,
                                    config.port,
                                    leaf_dial_opts,
                                )
                                .await
                                .with_context(|| {
                                    format!("SSH connect {}:{}", config.server, config.port)
                                })?,
                            )
                        };
                        if let Some(shadow) = shadow_tls.as_ref() {
                            crate::runtime::outbound::shadow_tls::wrap(
                                transport,
                                &config.server,
                                shadow,
                                leaf_dial_opts.timeout,
                            )
                            .await
                            .context("SSH over ShadowTLS")
                        } else {
                            Ok(transport)
                        }
                    },
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::WireGuard(config) = &leaf.outbound {
            let route_chain = chain.clone();
            let session = self
                .wireguard_session(
                    policy,
                    config,
                    leaf.underlying.as_deref(),
                    chain,
                    leaf_dial_opts,
                    dial_context.probe_resolver.clone(),
                )
                .await;
            let result = match session {
                Ok(session) => {
                    session
                        .connect(target_host, target_port, leaf_dial_opts.timeout)
                        .await
                }
                Err(error) => Err(error),
            };
            return finish_outbound_route(result, policy, route_chain);
        }
        if let Outbound::Tailscale(config) = &leaf.outbound {
            if leaf.shadow_tls.is_some() {
                bail!("Tailscale policy `{policy}` cannot use ShadowTLS");
            }
            let underlying = leaf
                .underlying
                .as_deref()
                .filter(|underlying| *underlying != "DIRECT")
                .map(str::to_string);
            let scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let control = self.tailscale_control_dial(policy, config, underlying.as_deref());
            let underlying_dial = underlying.map(|underlying| {
                self.tailscale_underlying_dial(
                    underlying,
                    chain.clone(),
                    dial_context.probe_resolver.clone(),
                )
            });
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::tailscale::dial_reused(
                    crate::runtime::outbound::tailscale::SessionRequest {
                        scope,
                        config: Arc::clone(config),
                        dial_options: leaf_dial_opts,
                        transport: crate::runtime::outbound::tailscale::PolicyTransportDials {
                            derp: underlying_dial,
                            control,
                        },
                        dynamic_route_sink: self.tailscale_route_sink(policy, config),
                        host_resolver: dial_context.probe_resolver.clone(),
                    },
                    &self.directories,
                    target_host,
                    target_port,
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::External(config) = &leaf.outbound {
            if leaf.underlying.is_some() {
                bail!("external policy `{policy}` cannot use underlying-proxy");
            }
            if leaf.shadow_tls.is_some() {
                bail!("external policy `{policy}` cannot use ShadowTLS");
            }
            let route_chain = chain.clone();
            return finish_outbound_route(
                crate::runtime::outbound::external::dial_reused(
                    format!("{:p}:{policy}", Arc::as_ptr(self)),
                    Arc::clone(config),
                    &self.directories,
                    target_host,
                    target_port,
                    leaf_dial_opts.timeout,
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::AnyTls {
            server,
            port,
            password,
            cdn,
            udp_relay: _,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            reuse: true,
        } = &leaf.outbound
            && (leaf.underlying.is_some() || leaf.shadow_tls.is_some())
        {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let transport_scope = format!(
                "{}:shadow={}",
                self.reusable_transport_scope(policy, underlying.as_deref()),
                shadow_tls
                    .as_ref()
                    .map_or(0, |config| config.version().as_u8())
            );
            let route_chain = chain.clone();
            let endpoint = crate::runtime::outbound::anytls::AnyTlsEndpoint {
                server,
                port: *port,
                password,
                cdn: cdn.as_ref(),
                tls: crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify: *skip_cert_verify,
                    fingerprint: *server_cert_fingerprint_sha256,
                    alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                    client_fingerprint: *client_fingerprint,
                    client_random: None,
                },
            };
            return finish_outbound_route(
                crate::runtime::outbound::anytls::dial_anytls_over_reused(
                    transport_scope,
                    &endpoint,
                    target_host,
                    target_port,
                    leaf_dial_opts.timeout,
                    || async {
                        let transport = if let Some(underlying) = underlying.as_deref() {
                            self.dial_inner(
                                underlying,
                                server,
                                *port,
                                chain.clone(),
                                DialContext::unresolved(dial_context.probe_resolver.clone()),
                            )
                            .await
                            .with_context(|| {
                                format!("underlying-proxy `{underlying}` to {server}:{port}")
                            })?
                        } else {
                            AnyStream::new(
                                crate::runtime::outbound::tcp_connect(
                                    server,
                                    *port,
                                    leaf_dial_opts,
                                )
                                .await
                                .with_context(|| format!("ShadowTLS connect {server}:{port}"))?,
                            )
                        };
                        let transport = if let Some(config) = shadow_tls.as_ref() {
                            crate::runtime::outbound::shadow_tls::wrap(
                                transport,
                                server,
                                config,
                                leaf_dial_opts.timeout,
                            )
                            .await
                            .context("AnyTLS over ShadowTLS")?
                        } else {
                            transport
                        };
                        crate::runtime::outbound::anytls::wrap_carrier(
                            transport,
                            &endpoint,
                            leaf_dial_opts.timeout,
                        )
                        .await
                        .context("anytls TLS over underlying-proxy")
                    },
                )
                .await,
                policy,
                route_chain,
            );
        }
        if let Outbound::Snell {
            server,
            port,
            psk,
            reuse,
            obfs_host,
            ech_config: Some(config),
            ..
        } = &leaf.outbound
        {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let via = if let Some(und) = underlying.as_deref() {
                let explained = self.explain_policy(und, server, "TCP").await;
                if explained.policy_chain.is_empty() {
                    und.to_owned()
                } else {
                    explained.policy_chain.join("::")
                }
            } else {
                "DIRECT".into()
            };
            let base_scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let shadow_identity = shadow_tls
                .as_ref()
                .map(|config| config.history_fingerprint());
            let scope = format!("{base_scope}:via={via}:shadow={shadow_identity:?}");
            let chain_len = chain.len();
            let store_scope = |actual: &[String]| {
                underlying.as_deref()?;
                let via = actual
                    .get(chain_len..)
                    .filter(|hops| !hops.is_empty())?
                    .join("::");
                Some(format!("{base_scope}:via={via}:shadow={shadow_identity:?}"))
            };
            let options = crate::runtime::outbound::snell::ech::Options {
                scope: &scope,
                server,
                port: *port,
                psk,
                sni: obfs_host.as_deref().unwrap_or(server),
                config,
                reuse: *reuse,
                physical: leaf_dial_opts.physical_identity(),
                timeout: leaf_dial_opts.timeout,
            };
            let result = crate::runtime::outbound::snell::ech::dial(
                options,
                target_host,
                target_port,
                store_scope,
                || async {
                    let transport = if let Some(und) = underlying.as_deref() {
                        self.dial_inner(
                            und,
                            server,
                            *port,
                            chain.clone(),
                            DialContext::unresolved(dial_context.probe_resolver.clone()),
                        )
                        .await?
                    } else {
                        AnyStream::new(
                            crate::runtime::outbound::tcp_connect(server, *port, leaf_dial_opts)
                                .await?,
                        )
                    };
                    if let Some(config) = shadow_tls.as_ref() {
                        let route = transport.outbound_route_parts();
                        let mut wrapped = crate::runtime::outbound::shadow_tls::wrap(
                            transport,
                            server,
                            config,
                            leaf_dial_opts.timeout,
                        )
                        .await?;
                        if let Some((chain, node)) = route {
                            wrapped.set_outbound_route(chain, node);
                        }
                        Ok(wrapped)
                    } else {
                        Ok(transport)
                    }
                },
            )
            .await;
            let route_chain = result
                .as_ref()
                .ok()
                .map(|stream| stream.outbound_policy_chain_or(&chain))
                .unwrap_or_else(|| chain.clone());
            return finish_outbound_route(result, policy, route_chain);
        }
        // Snell v6 reuse is sequential CONNECTs on one physical TCP. Consult
        // the node-scoped pool before dialing underlying-proxy so a hit does
        // not open a fresh hop that is then discarded.
        if let Outbound::SnellV6 {
            server,
            port,
            psk,
            user_key,
            mode,
            reuse: true,
            ..
        } = &leaf.outbound
        {
            let underlying = leaf.underlying.clone();
            let shadow_tls = leaf.shadow_tls.clone();
            let server = server.clone();
            let port = *port;
            let via_scope = if let Some(und) = underlying.as_deref() {
                let explained = self.explain_policy(und, &server, "TCP").await;
                if explained.policy_chain.is_empty() {
                    und.to_string()
                } else {
                    explained.policy_chain.join("::")
                }
            } else {
                "DIRECT".to_string()
            };
            let base_scope = self.reusable_transport_scope(policy, underlying.as_deref());
            let shadow_version = shadow_tls
                .as_ref()
                .map_or(0, |config| config.version().as_u8());
            let reuse_scope = format!("{base_scope}:via={via_scope}:shadow={shadow_version}");
            let client = crate::runtime::outbound::snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                *mode,
            );
            // The lookup scope predicts the underlying path; the stored scope
            // must come from the chain the transport actually took so a
            // selection switch between explain and dial cannot pool the
            // session under the wrong hop.
            let chain_len = chain.len();
            let store_scope = |actual: &[String]| {
                underlying.as_deref()?;
                let via = actual
                    .get(chain_len..)
                    .filter(|hops| !hops.is_empty())?
                    .join("::");
                Some(format!("{base_scope}:via={via}:shadow={shadow_version}"))
            };
            let result =
                crate::runtime::outbound::snell::v6::reuse::dial_reused_with_physical_identity(
                    client,
                    &reuse_scope,
                    crate::runtime::outbound::snell::v6::reuse::V6Node {
                        server: &server,
                        server_port: port,
                        physical_dial: leaf_dial_opts.physical_identity(),
                    },
                    crate::runtime::outbound::snell::v6::reuse::V6Target {
                        host: target_host,
                        port: target_port,
                        deadline: leaf_dial_opts.timeout,
                    },
                    store_scope,
                    || async {
                        let transport = if let Some(und) = underlying.as_deref() {
                            self.dial_inner(
                                und,
                                &server,
                                port,
                                chain.clone(),
                                DialContext::unresolved(dial_context.probe_resolver.clone()),
                            )
                            .await
                            .with_context(|| {
                                format!("underlying-proxy `{und}` to {server}:{port}")
                            })?
                        } else {
                            AnyStream::new(
                                crate::runtime::outbound::tcp_connect(
                                    &server,
                                    port,
                                    leaf_dial_opts,
                                )
                                .await
                                .with_context(|| format!("snell v6 connect {server}:{port}"))?,
                            )
                        };
                        if let Some(config) = shadow_tls.as_ref() {
                            crate::runtime::outbound::shadow_tls::wrap(
                                transport,
                                &server,
                                config,
                                leaf_dial_opts.timeout,
                            )
                            .await
                            .with_context(|| {
                                format!("ShadowTLS v{} for `{policy}`", config.version().as_u8())
                            })
                        } else {
                            Ok(transport)
                        }
                    },
                )
                .await;
            let route_chain = match &result {
                Ok(stream) => stream.outbound_policy_chain_or(&chain),
                Err(_) => chain.clone(),
            };
            return finish_outbound_route(result, policy, route_chain);
        }
        // underlying-proxy: first reach the proxy server via another policy.
        let (mut transport, route_chain) = if let Some(und) = &leaf.underlying {
            let (srv, port) = leaf.outbound.proxy_endpoint().with_context(|| {
                "underlying-proxy set but outbound has no remote endpoint".to_string()
            })?;
            debug!(
                underlying = %und,
                proxy = %srv,
                port,
                "dial via underlying-proxy"
            );
            let transport = self
                .dial_inner(
                    und,
                    srv,
                    port,
                    chain.clone(),
                    DialContext::unresolved(dial_context.probe_resolver.clone()),
                )
                .await
                .with_context(|| format!("underlying-proxy `{und}` to {srv}:{port}"))?;
            let route_chain = transport.outbound_policy_chain_or(&chain);
            (Some(transport), route_chain)
        } else {
            (None, chain)
        };
        if let Some(config) = leaf.shadow_tls.as_ref() {
            let (server, port) = leaf.outbound.proxy_endpoint().with_context(|| {
                "ShadowTLS configured but outbound has no TCP proxy endpoint".to_string()
            })?;
            let raw = match transport.take() {
                Some(stream) => stream,
                None => AnyStream::new(
                    crate::runtime::outbound::tcp_connect(server, port, leaf_dial_opts)
                        .await
                        .with_context(|| format!("ShadowTLS connect {server}:{port}"))?,
                ),
            };
            transport = Some(
                crate::runtime::outbound::shadow_tls::wrap(
                    raw,
                    server,
                    config,
                    leaf_dial_opts.timeout,
                )
                .await
                .with_context(|| {
                    format!("ShadowTLS v{} for `{policy}`", config.version().as_u8())
                })?,
            );
        }
        finish_outbound_route(
            outbound::dial_with_transport(
                &leaf.outbound,
                transport,
                target_host,
                target_port,
                leaf_dial_opts,
                dial_context.target_addresses,
                &self.reusable_transport_scope(policy, leaf.underlying.as_deref()),
            )
            .await,
            policy,
            route_chain,
        )
    }
}
