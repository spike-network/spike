use super::*;

pub(in crate::runtime) fn group_def_from_parsed(
    name: &str,
    g: &crate::profile::ParsedGroup,
    leaf_names: &[String],
) -> Result<GroupDef> {
    let kind = match g.type_name.to_ascii_lowercase().as_str() {
        "select" => GroupKind::Select,
        "url-test" | "url" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => GroupKind::LoadBalance,
        "smart" => GroupKind::Smart,
        "subnet" | "ssid" => GroupKind::Subnet,
        other => {
            tracing::warn!(group = %name, %other, "unknown group type; using Other");
            GroupKind::Other
        }
    };

    let mut members = g.members.clone();
    let mut subnet_conditions = if kind == GroupKind::Subnet {
        g.ordered_params
            .iter()
            .filter(|(key, _)| crate::profile::is_subnet_condition_parameter(key))
            .map(|(expression, member)| {
                NetworkExpression::parse(expression)
                    .map(|expression| (expression, member.clone()))
                    .map_err(anyhow::Error::msg)
                    .with_context(|| {
                        format!("proxy group `{name}` has invalid subnet condition `{expression}`")
                    })
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    if kind == GroupKind::Subnet
        && let Some(cellular) = param(&g.params, "cellular")
    {
        subnet_conditions.insert(
            0,
            (
                NetworkExpression::Type(crate::runtime::network::NetworkType::Cellular),
                cellular.to_string(),
            ),
        );
    }
    if kind == GroupKind::Subnet {
        for (_, member) in &subnet_conditions {
            if !members.contains(member) {
                members.push(member.clone());
            }
        }
        if let Some(cellular) = param(&g.params, "cellular")
            && !members.iter().any(|candidate| candidate == cellular)
        {
            members.push(cellular.to_string());
        }
        if let Some(default) = param(&g.params, "default")
            && !members.iter().any(|candidate| candidate == default)
        {
            members.push(default.to_string());
        }
    }

    // include-all-proxies=true
    if param_true(&g.params, "include-all-proxies") {
        let filter = param(&g.params, "policy-regex-filter");
        for ln in leaf_names {
            if members.contains(ln) {
                continue;
            }
            if !crate::runtime::provider::policy_path::name_matches_filter(ln, filter) {
                continue;
            }
            members.push(ln.clone());
        }
    }

    let include_other_groups = param(&g.params, "include-other-group")
        .map(|raw| {
            raw.trim()
                .trim_matches('"')
                .split(',')
                .map(|group| group.trim().trim_matches('"').trim().to_string())
                .filter(|group| !group.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let interval = if kind == GroupKind::Smart {
        SMART_PROBE_INTERVAL
    } else {
        param(&g.params, "interval")
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(600))
    };
    let timeout = param(&g.params, "timeout")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs);
    let tolerance_ms = param(&g.params, "tolerance")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let evaluate_before_use = param_true(&g.params, "evaluate-before-use");
    let persistent = param_true(&g.params, "persistent");
    let hidden = param_true(&g.params, "hidden");
    let category = param(&g.params, "category")
        .map(str::trim)
        .filter(|category| !category.is_empty())
        .map(str::to_string);
    let default_member = param(&g.params, "default").map(|s| s.to_string());
    let underlying = param(&g.params, "underlying-proxy").map(str::to_string);
    let policy_path = param(&g.params, "policy-path").map(|s| s.to_string());
    // update-interval applies to policy-path refresh. Zero or an unreadable
    // value means the 24h default; a negative value disables automatic refresh.
    let default_interval =
        Duration::from_secs(crate::profile::DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS);
    let policy_path_update_interval =
        match param(&g.params, "update-interval").and_then(|s| s.trim().parse::<i64>().ok()) {
            Some(seconds @ 1..) => Some(Duration::from_secs(seconds.unsigned_abs())),
            Some(..=-1) => None,
            _ => Some(default_interval),
        };
    let policy_regex_filter = param(&g.params, "policy-regex-filter")
        .or_else(|| param(&g.params, "policy-path-regex-filter"))
        .map(|s| s.to_string());
    let external_policy_name_prefix =
        param(&g.params, "external-policy-name-prefix").map(|s| s.to_string());
    let external_policy_modifier =
        param(&g.params, "external-policy-modifier").map(|s| s.to_string());
    let smart_priorities = param(&g.params, "policy-priority")
        .map(parse_smart_priorities)
        .transpose()?
        .unwrap_or_default();

    // policy-path / include-* may leave members empty until remote load — OK for MVP
    Ok(GroupDef {
        name: name.to_string(),
        kind,
        direct_members: members.clone(),
        members,
        hidden,
        category,
        include_other_groups,
        interval,
        timeout,
        tolerance_ms,
        evaluate_before_use,
        persistent,
        default_member,
        subnet_conditions,
        subnet_network: None,
        underlying,
        policy_path,
        policy_path_update_interval,
        policy_regex_filter,
        external_policy_name_prefix,
        external_policy_modifier,
        smart_priorities,
        smart_priority_adjustments: OnceLock::new(),
    })
}

/// Parse proxy body into leaf (outbound + optional underlying-proxy).
pub fn leaf_from_proxy_body(body: &str) -> Result<LeafPolicy> {
    leaf_from_proxy_body_with_keystore(body, &KeystoreStore::default(), None)
}

pub(super) fn leaf_from_proxy_body_with_keystore(
    body: &str,
    keystore: &KeystoreStore,
    profile: Option<&Profile>,
) -> Result<LeafPolicy> {
    let p = parse_proxy_body(body).map_err(|e| anyhow::anyhow!(e))?;
    let underlying = p
        .params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("underlying-proxy"))
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty());
    if underlying.is_some()
        && matches!(
            p.type_name.to_ascii_lowercase().as_str(),
            "hysteria2" | "tuic" | "tuic-v5" | "masque"
        )
        && param_str(&p, "port-hopping").is_some_and(|value| !value.trim().is_empty())
    {
        bail!(
            "{} port-hopping cannot be combined with underlying-proxy",
            p.type_name
        );
    }
    let test_url = param_str(&p, "test-url").filter(|value| !value.is_empty());
    if let Some(url) = &test_url {
        crate::runtime::url_pattern::validate_probe_url(url).context("invalid policy test-url")?;
    }
    let test_timeout = match param_str(&p, "test-timeout") {
        Some(value) => Some(
            crate::runtime::general::parse_duration_secs(&value)
                .with_context(|| format!("invalid test-timeout `{value}`"))?,
        ),
        None => None,
    };
    let test_udp = param_str(&p, "test-udp")
        .map(|value| {
            UdpProbeTarget::parse(&value)
                .map_err(|error| anyhow::anyhow!("invalid test-udp `{value}`: {error}"))
        })
        .transpose()?;
    let interface = match param_str(&p, "interface") {
        Some(name) => Some(crate::runtime::outbound::InterfaceBinding::new(
            name.trim().trim_matches('"'),
            param_bool_or(&p, &["allow-other-interface"], false),
            param_bool_or(&p, &["dns-follow-interface"], false),
        )?),
        None => {
            if param_bool_or(&p, &["allow-other-interface"], false)
                || param_bool_or(&p, &["dns-follow-interface"], false)
            {
                bail!("allow-other-interface and dns-follow-interface require interface");
            }
            None
        }
    };
    let ip_version = param_str(&p, "ip-version")
        .map(|value| crate::runtime::outbound::IpVersion::parse(&value))
        .transpose()?
        .unwrap_or_default();
    let tfo = param_bool_or(&p, &["tfo"], false);
    let tos = param_str(&p, "tos")
        .map(|value| parse_tos(&value))
        .transpose()?;
    let ecn = param_str(&p, "ecn")
        .map(|value| crate::runtime::outbound::EcnMode::parse(&value))
        .transpose()?
        .unwrap_or_default();
    let block_quic = param_str(&p, "block-quic")
        .map(|value| crate::runtime::outbound::BlockQuicMode::parse(&value))
        .transpose()?
        .unwrap_or_default();
    let mut outbound = outbound_from_parsed(&p, keystore, profile)?;
    if let (Some(_), Outbound::Tailscale(config)) = (interface, &mut outbound) {
        Arc::make_mut(config).bound_interface = true;
    }
    if interface.is_some() && matches!(outbound, Outbound::WireGuard(_)) {
        bail!(
            "interface binding is not supported by {} policies",
            p.type_name
        );
    }
    let shadow_tls = shadow_tls_from_parsed(&p, &outbound)?;
    if shadow_tls.is_some()
        && matches!(
            outbound,
            Outbound::H2Connect {
                udp_relay: true,
                ..
            }
        )
    {
        bail!("h2-connect udp-relay cannot be combined with ShadowTLS");
    }
    Ok(LeafPolicy {
        outbound,
        interface,
        ip_version,
        tfo,
        tos,
        ecn,
        block_quic,
        shadow_tls: shadow_tls.map(Box::new),
        underlying,
        test_url,
        test_timeout,
        test_udp,
    })
}

/// Imports share links and keeps only the definitions the dialers accept, so
/// a link the runtime would refuse is reported instead of saved.
pub fn import_share_links(text: &str) -> Vec<crate::profile::ShareLinkImport> {
    let mut imports = crate::profile::import_share_links(text);
    for import in &mut imports {
        if let Some(proxy) = &import.proxy
            && let Err(error) = outbound_from_proxy_body(&proxy.definition)
        {
            import.error = Some(format!("{error:#}"));
            import.proxy = None;
        }
    }
    imports
}

/// Back-compat helper used by tests.
pub fn outbound_from_proxy_body(body: &str) -> Result<Outbound> {
    Ok(leaf_from_proxy_body(body)?.outbound)
}

/// Validate and build one proxy body with the profile's `[Keystore]` context.
///
/// The compatibility report uses this path for `client-cert` policies so it
/// does not incorrectly classify a valid PKCS#12 reference as unsupported.
pub(crate) fn outbound_from_proxy_body_with_profile(
    body: &str,
    profile: &Profile,
) -> Result<Outbound> {
    let keystore = KeystoreStore::from_profile(profile)?;
    Ok(leaf_from_proxy_body_with_keystore(body, &keystore, Some(profile))?.outbound)
}

#[cfg(any(test, feature = "test-support"))]
pub fn test_client_pkcs12(password: &str) -> String {
    use base64::Engine as _;

    let certified = rcgen::generate_simple_self_signed(vec!["client.example.test".into()]).unwrap();
    let private_key =
        p12_keystore::PrivateKey::from_der(&certified.signing_key.serialize_der()).unwrap();
    let certificate = p12_keystore::Certificate::from_der(certified.cert.der()).unwrap();
    let chain = p12_keystore::PrivateKeyChain::new("client", private_key, [certificate]);
    let mut store = p12_keystore::KeyStore::new();
    store.add_entry(
        "client",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
    );
    base64::engine::general_purpose::STANDARD.encode(store.writer(password).write().unwrap())
}

fn parse_server_port(p: &crate::profile::ParsedProxy) -> Result<(String, u16)> {
    let server = p
        .server
        .clone()
        .ok_or_else(|| anyhow::anyhow!("missing server"))?;
    let port = p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?;
    Ok((server, port))
}

fn parse_port_hopping(
    p: &crate::profile::ParsedProxy,
) -> Result<Option<crate::runtime::outbound::port_hopping::PortHoppingConfig>> {
    let hopping_interval = param_str(p, "port-hopping-interval");
    param_str(p, "port-hopping")
        .map(|value| {
            crate::runtime::outbound::port_hopping::PortHoppingConfig::parse(
                &value,
                hopping_interval.as_deref(),
            )
        })
        .transpose()
}

fn parse_http_outbound(
    p: &crate::profile::ParsedProxy,
    tls: bool,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Http {
        server,
        port,
        username: param_str(p, "username").or_else(|| p.positional.first().cloned()),
        password: param_str(p, "password").or_else(|| p.positional.get(1).cloned()),
        tls,
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        client_fingerprint: tls_client_fingerprint(p, tls)?,
        always_use_connect: param_bool(p, &["always-use-connect"]),
        headers: param_str(p, "headers"),
    })
}

fn parse_socks5_outbound(
    p: &crate::profile::ParsedProxy,
    tls: bool,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Socks5 {
        server,
        port,
        username: param_str(p, "username").or_else(|| p.positional.first().cloned()),
        password: param_str(p, "password").or_else(|| p.positional.get(1).cloned()),
        tls,
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-common-name-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        client_fingerprint: tls_client_fingerprint(p, tls)?,
        udp_relay: param_bool(p, &["udp-relay"]),
    })
}

fn parse_shadowsocks_outbound(p: &crate::profile::ParsedProxy) -> Result<Outbound> {
    let method = param_str(p, "encrypt-method")
        .ok_or_else(|| anyhow::anyhow!("ss missing encrypt-method"))?;
    let parsed_method = SsMethod::parse(&method)?;
    // `none` requires no password; every other method does.
    let password = if parsed_method == SsMethod::None {
        param_str(p, "password").unwrap_or_default()
    } else {
        param_str(p, "password").ok_or_else(|| anyhow::anyhow!("ss missing password"))?
    };
    let udp_port = param_str(p, "udp-port")
        .map(|value| {
            value
                .parse::<u16>()
                .with_context(|| format!("invalid Shadowsocks udp-port `{value}`"))
                .and_then(|port| {
                    if port == 0 {
                        bail!("Shadowsocks udp-port must be between 1 and 65535");
                    }
                    Ok(port)
                })
        })
        .transpose()?;
    let plugin = param_str(p, "plugin");
    let plugin_opts = param_str(p, "plugin-opts");
    if plugin
        .as_deref()
        .is_some_and(|value| value.trim().is_empty())
    {
        bail!("Shadowsocks SIP003 plugin executable must not be empty");
    }
    if plugin_opts.is_some() && plugin.is_none() {
        bail!("Shadowsocks plugin-opts requires plugin");
    }
    if plugin.is_some() && param_str(p, "obfs").is_some() {
        bail!("Shadowsocks SIP003 plugin cannot be combined with built-in obfs");
    }
    if plugin.is_some() && param_bool(p, &["udp-relay"]) {
        bail!("classic Shadowsocks SIP003 plugins do not carry UDP");
    }
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Shadowsocks {
        server,
        port,
        method: parsed_method,
        password,
        obfs: param_str(p, "obfs"),
        obfs_host: param_str(p, "obfs-host"),
        obfs_uri: param_str(p, "obfs-uri"),
        plugin,
        plugin_opts,
        udp_port,
        udp_relay: param_bool(p, &["udp-relay"]),
    })
}

fn parse_trojan_outbound(
    p: &crate::profile::ParsedProxy,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let password =
        param_str(p, "password").ok_or_else(|| anyhow::anyhow!("trojan missing password"))?;
    let ws = param_bool(p, &["ws"]);
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Trojan {
        server,
        port,
        password,
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        client_fingerprint: tls_client_fingerprint(p, true)?,
        ws,
        ws_path: param_str(p, "ws-path"),
        ws_headers: param_str(p, "ws-headers"),
        ws_http_upgrade: ws && param_bool(p, &["ws-http-upgrade"]),
    })
}

fn parse_snell_outbound(p: &crate::profile::ParsedProxy) -> Result<Outbound> {
    let psk = param_str(p, "psk").ok_or_else(|| anyhow::anyhow!("snell missing psk"))?;
    let version_value = param_str(p, "version").unwrap_or_else(|| "1".to_string());
    let version = version_value
        .parse::<u8>()
        .with_context(|| format!("invalid Snell version `{version_value}`"))?;
    let (server, port) = parse_server_port(p)?;
    let udp_port = param_str(p, "udp-port")
        .map(|value| {
            value
                .parse::<u16>()
                .with_context(|| format!("invalid Snell udp-port `{value}`"))
                .and_then(|port| {
                    if port == 0 {
                        bail!("Snell udp-port must be between 1 and 65535");
                    }
                    Ok(port)
                })
        })
        .transpose()?;
    let user_key = param_str(p, "user-key").unwrap_or_default();
    let mode_value = param_str(p, "mode");
    if version != 6 && mode_value.is_some() {
        bail!("Snell mode is only supported by v6, not version {version}");
    }
    let obfs = param_str(p, "obfs");
    let ech_config = param_str(p, "ech-config");
    let ech = obfs
        .as_deref()
        .is_some_and(|mode| mode.eq_ignore_ascii_case("ech-tls"));
    if ech {
        if version != 4 {
            bail!("Snell ech-tls requires version=4");
        }
        if param_str(p, "obfs-uri").is_some() {
            bail!("Snell ech-tls does not support obfs-uri");
        }
        let config = ech_config
            .as_deref()
            .context("Snell ech-tls requires ech-config")?;
        spike_transport::ech::EchClient::new(config)?;
    } else if ech_config.is_some() {
        bail!("Snell ech-config requires obfs=ech-tls");
    }
    let ech_config = ech_config
        .map(|encoded| {
            Ok::<_, anyhow::Error>(crate::runtime::outbound::snell::ech::Config {
                encoded,
                skip_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                fingerprint: tls_fingerprint(p)?,
            })
        })
        .transpose()?;
    if version == 6
        && (obfs.is_some()
            || param_str(p, "obfs-host").is_some()
            || param_str(p, "obfs-uri").is_some())
    {
        bail!("Snell v6 does not support obfuscation parameters");
    }
    if let Some(mode) = obfs.as_deref().filter(|_| !ech) {
        if version <= 3 && !matches!(mode.to_ascii_lowercase().as_str(), "http" | "tls") {
            bail!("Snell v1-v3 obfs expects `http` or `tls`, got `{mode}`");
        }
        if matches!(version, 4 | 5) {
            if mode.eq_ignore_ascii_case("tls") {
                bail!("Snell version {version} does not support TLS obfuscating");
            }
            if !mode.eq_ignore_ascii_case("http") {
                bail!("Snell obfs only supports `http`, got `{mode}`");
            }
        }
    }
    match version {
        1..=3 => {
            let reuse = version == 2;
            let obfs_host = param_str(p, "obfs-host");
            let obfs_uri = param_str(p, "obfs-uri");
            Ok(Outbound::Snell {
                server,
                port,
                udp_port,
                psk,
                version,
                reuse,
                obfs,
                obfs_host,
                obfs_uri,
                ech_config,
                udp_relay: param_bool_strict(p, "udp-relay")?.unwrap_or(true),
            })
        }
        4 | 5 => {
            let reuse = param_bool_strict(p, "reuse")?.unwrap_or(false);
            let obfs_host = param_str(p, "obfs-host");
            let obfs_uri = param_str(p, "obfs-uri");
            Ok(Outbound::Snell {
                server,
                port,
                udp_port,
                psk,
                version,
                reuse,
                obfs,
                obfs_host,
                obfs_uri,
                ech_config,
                udp_relay: param_bool_strict(p, "udp-relay")?.unwrap_or(true),
            })
        }
        6 => {
            let mode_value = mode_value.unwrap_or_else(|| "default".to_string());
            let mode =
                crate::runtime::outbound::snell::v6::Mode::parse(&mode_value).ok_or_else(|| {
                    anyhow::anyhow!(
                        "Snell v6 mode must be `default`, `unshaped` or `unsafe-raw`, got `{mode_value}`"
                    )
                })?;
            Ok(Outbound::SnellV6 {
                server,
                port,
                udp_port,
                psk,
                user_key,
                mode,
                reuse: param_bool_strict(p, "reuse")?.unwrap_or(false),
            })
        }
        _ => bail!("unsupported Snell version `{version}`; Spike implements v1 through v6"),
    }
}

fn parse_anytls_outbound(
    p: &crate::profile::ParsedProxy,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    p.validate_anytls_tls().map_err(anyhow::Error::msg)?;
    let password =
        param_str(p, "password").ok_or_else(|| anyhow::anyhow!("anytls missing password"))?;
    let cdn = crate::profile::AnyTlsCdn::parse(
        param_str(p, "obfs").as_deref(),
        param_str(p, "obfs-host").as_deref(),
        param_str(p, "obfs-uri").as_deref(),
    )
    .map_err(anyhow::Error::msg)?;
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::AnyTls {
        server,
        port,
        password,
        cdn,
        udp_relay: param_bool_strict(p, "udp-relay")?.unwrap_or(true),
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        client_fingerprint: tls_client_fingerprint(p, true)?,
        reuse: param_bool_or(p, &["reuse"], true),
    })
}

fn parse_hysteria2_outbound(
    p: &crate::profile::ParsedProxy,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let password =
        param_str(p, "password").ok_or_else(|| anyhow::anyhow!("hysteria2 missing password"))?;
    let salamander = param_str(p, "salamander-password");
    let gecko = param_str(p, "gecko-password");
    if salamander.is_some() && gecko.is_some() {
        bail!("hysteria2 salamander-password and gecko-password are mutually exclusive");
    }
    let port_hopping = parse_port_hopping(p)?;
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Hysteria2 {
        server,
        port,
        password,
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        port_hopping,
        salamander,
        gecko,
        download_bandwidth: param_str(p, "download-bandwidth"),
        upload_bandwidth: param_str(p, "upload-bandwidth"),
    })
}

fn parse_h2_connect_outbound(
    p: &crate::profile::ParsedProxy,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let trust = p.type_name.eq_ignore_ascii_case("trust-tunnel");
    let h3 = param_bool_strict(p, "h3")?.unwrap_or(false);
    if h3 && !trust {
        bail!("h3 is only supported by trust-tunnel");
    }
    if trust && param_bool(p, &["udp-relay"]) {
        bail!("trust-tunnel does not support udp-relay");
    }
    let mut username = param_str(p, "username");
    let mut password = param_str(p, "password");
    if trust {
        username = Some(
            username
                .filter(|value| !value.is_empty())
                .ok_or_else(|| anyhow::anyhow!("trust-tunnel missing username"))?,
        );
        password = Some(
            password
                .filter(|value| !value.is_empty())
                .ok_or_else(|| anyhow::anyhow!("trust-tunnel missing password"))?,
        );
    }
    let (server, port) = parse_server_port(p)?;
    let client_random = trust_tunnel_client_random(p, trust, &server)?;
    Ok(Outbound::H2Connect {
        server,
        port,
        username,
        password,
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        client_fingerprint: tls_client_fingerprint(p, !h3)?,
        headers: param_str(p, "headers"),
        max_streams: crate::runtime::outbound::h2_connect::parse_max_streams(
            param_str(p, "max-streams").as_deref(),
        ),
        udp_relay: !trust && param_bool(p, &["udp-relay"]),
        trust_tunnel: trust,
        client_random,
        h3,
    })
}

/// `client-random-auth-key` or `client-random-prefix`, which TrustTunnel
/// endpoints use to admit clients by their TLS client random.
fn trust_tunnel_client_random(
    p: &crate::profile::ParsedProxy,
    trust: bool,
    server: &str,
) -> Result<Option<spike_transport::ClientRandomRule>> {
    use spike_transport::ClientRandomRule;
    const AUTH_KEY: &str = "client-random-auth-key";
    const PREFIX: &str = "client-random-prefix";
    let auth_key = param_str(p, AUTH_KEY);
    let prefix = param_str(p, PREFIX);
    if !trust {
        if let Some(key) = [AUTH_KEY, PREFIX]
            .into_iter()
            .find(|key| param_str(p, key).is_some())
        {
            bail!("{key} is only supported by trust-tunnel");
        }
        return Ok(None);
    }
    match (auth_key, prefix) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => bail!(
            "client-random-prefix and client-random-auth-key cannot be used together. \
             The server ignores the prefix when it checks an auth key, so set only the one \
             that matches the server's rules."
        ),
        (Some(value), None) => {
            let rule = ClientRandomRule::parse_auth_key(&value)
                .ok_or_else(|| anyhow::anyhow!("The value of `{AUTH_KEY}` is invalid."))?;
            let sni_disabled = param_str(p, "sni").is_some_and(|sni| {
                let sni = sni.trim();
                sni.is_empty() || sni.eq_ignore_ascii_case("off")
            });
            let server_is_ip = param_str(p, "sni").is_none()
                && server
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok();
            if sni_disabled || server_is_ip {
                bail!(
                    "client-random-auth-key requires an SNI. \
                     Set the sni parameter when the server address is an IP address."
                );
            }
            Ok(Some(rule))
        }
        (None, Some(value)) => ClientRandomRule::parse_prefix(&value)
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("The value of `{PREFIX}` is invalid.")),
    }
}

fn parse_masque_outbound(
    p: &crate::profile::ParsedProxy,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let port_hopping = parse_port_hopping(p)?;
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Masque {
        server,
        port,
        username: param_str(p, "username"),
        password: param_str(p, "password"),
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        port_hopping,
    })
}

fn parse_vmess_outbound(
    p: &crate::profile::ParsedProxy,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    let aead = param_bool_strict(p, "vmess-aead")?.unwrap_or(false);
    let uuid =
        param_str(p, "username").ok_or_else(|| anyhow::anyhow!("vmess missing username (uuid)"))?;
    let security = crate::runtime::outbound::vmess::VmessSecurity::parse(
        param_str(p, "encrypt-method").as_deref().unwrap_or("auto"),
    );
    let sni = param_str(p, "sni");
    let ws = param_bool(p, &["ws"]);
    let tls = sni.is_some() || param_bool(p, &["tls"]);
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Vmess {
        server,
        port,
        uuid,
        security,
        tls,
        sni,
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn: tls_alpn(p),
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        client_fingerprint: tls_client_fingerprint(p, tls)?,
        aead,
        ws,
        ws_path: param_str(p, "ws-path"),
        ws_headers: param_str(p, "ws-headers"),
        ws_http_upgrade: ws && param_bool(p, &["ws-http-upgrade"]),
    })
}

fn parse_vless_outbound(
    p: &crate::profile::ParsedProxy,
    uses_tls: bool,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    for name in ["flow", "grpc", "grpc-service-name", "xhttp", "xhttp-path"] {
        if param_str(p, name).is_some_and(|value| !value.is_empty() && value != "false") {
            bail!("vless `{name}` is not supported yet");
        }
    }
    if let Some(encryption) = param_str(p, "encryption")
        && !encryption.eq_ignore_ascii_case("none")
    {
        bail!("vless encryption `{encryption}` is not supported; use none");
    }
    let user = param_str(p, "username")
        .or_else(|| param_str(p, "uuid"))
        .ok_or_else(|| anyhow::anyhow!("vless missing username (uuid)"))?;
    let ws = param_bool(p, &["ws"]);
    let reality = if let Some(key) = param_str(p, "reality-public-key") {
        anyhow::ensure!(!ws, "REALITY does not support WebSocket carriers");
        anyhow::ensure!(
            !param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"])
                && tls_fingerprint(p)?.is_none()
                && client_identity.is_none()
                && param_str(p, "server-cert-verify-name").is_none(),
            "REALITY cannot be combined with ordinary TLS verification options"
        );
        anyhow::ensure!(
            param_str(p, "tls").is_none() || param_bool(p, &["tls"]),
            "REALITY requires TLS"
        );
        anyhow::ensure!(
            tls_alpn(p).is_empty() || tls_alpn(p) == ["h2", "http/1.1"],
            "REALITY requires alpn=h2,http/1.1"
        );
        Some(
            spike_transport::reality::RealityConfig::new(
                &param_str(p, "sni").context("REALITY requires sni")?,
                &key,
                &param_str(p, "reality-short-id").unwrap_or_default(),
                tls_client_fingerprint(p, true)?,
            )?
            .with_mldsa65_verify(param_str(p, "reality-mldsa65-verify").as_deref())?,
        )
    } else {
        anyhow::ensure!(
            param_str(p, "reality-short-id").is_none()
                && param_str(p, "reality-mldsa65-verify").is_none(),
            "REALITY parameters require reality-public-key"
        );
        None
    };
    // REALITY runs its own handshake with the template it was given.
    let client_fingerprint = tls_client_fingerprint(p, uses_tls && reality.is_none())?;
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Vless(Box::new(
        crate::runtime::outbound::vless::VlessConfig {
            reality,
            server,
            port,
            id: crate::runtime::outbound::vless::parse_user_id(&user)?,
            tls: uses_tls,
            sni: param_str(p, "sni"),
            skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
            server_cert_fingerprint_sha256: tls_fingerprint(p)?,
            alpn: tls_alpn(p),
            client_identity,
            server_cert_verify_name: param_str(p, "server-cert-verify-name"),
            client_fingerprint,
            ws,
            ws_path: param_str(p, "ws-path"),
            ws_headers: param_str(p, "ws-headers"),
            ws_http_upgrade: ws && param_bool(p, &["ws-http-upgrade"]),
        },
    )))
}

fn parse_tuic_outbound(
    p: &crate::profile::ParsedProxy,
    t: &str,
    client_identity: Option<Arc<TlsClientIdentity>>,
) -> Result<Outbound> {
    // `tuic` carries no version parameter: a token selects v4, and a
    // UUID without a token selects v5.
    let is_v5 =
        t == "tuic-v5" || (param_str(p, "token").is_none() && param_str(p, "uuid").is_some());
    let (token, uuid, password) =
        if is_v5 {
            (
                None,
                Some(
                    param_str(p, "uuid")
                        .or_else(|| param_str(p, "username"))
                        .ok_or_else(|| anyhow::anyhow!("tuic-v5 requires uuid="))?,
                ),
                Some(
                    param_str(p, "password")
                        .ok_or_else(|| anyhow::anyhow!("{t} v5 requires password="))?,
                ),
            )
        } else {
            (
                Some(param_str(p, "token").ok_or_else(|| {
                    anyhow::anyhow!("tuic requires token= or uuid= with password=")
                })?),
                None,
                None,
            )
        };
    let alpn = tls_alpn(p);
    let port_hopping = parse_port_hopping(p)?;
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Tuic {
        server,
        port,
        token,
        uuid,
        password,
        sni: param_str(p, "sni"),
        skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        server_cert_fingerprint_sha256: tls_fingerprint(p)?,
        alpn,
        client_identity,
        server_cert_verify_name: param_str(p, "server-cert-verify-name"),
        port_hopping,
    })
}

fn parse_ssh_outbound(
    p: &crate::profile::ParsedProxy,
    keystore: &KeystoreStore,
) -> Result<Outbound> {
    let username = param_str(p, "username")
        .filter(|value| !value.is_empty())
        .context("ssh missing username")?;
    let auth = if let Some(key_name) = param_str(p, "private-key") {
        SshAuth::PrivateKey(keystore.ssh_private_key(&key_name)?)
    } else {
        SshAuth::Password(
            param_str(p, "password")
                .filter(|value| !value.is_empty())
                .context("ssh requires a non-empty password or private-key")?,
        )
    };
    let (server, port) = parse_server_port(p)?;
    Ok(Outbound::Ssh(SshConfig {
        server,
        port,
        username,
        auth,
        idle_timeout: SshConfig::idle_timeout(param_str(p, "idle-timeout").as_deref())?,
        server_fingerprints: crate::runtime::outbound::ssh::parse_server_fingerprints(
            param_str(p, "server-fingerprint").as_deref(),
        )?,
    }))
}

fn parse_wireguard_outbound(
    p: &crate::profile::ParsedProxy,
    profile: Option<&Profile>,
    keystore: &KeystoreStore,
) -> Result<Outbound> {
    let section_name = param_str(p, "section-name")
        .filter(|value| !value.is_empty())
        .context("wireguard missing section-name")?;
    let profile = profile
        .context("wireguard runtime construction requires its referenced profile section")?;
    Ok(Outbound::WireGuard(
        crate::runtime::outbound::wireguard::config_with_keystore(
            profile,
            &section_name,
            |name| keystore.wireguard_private_key(name),
        )?,
    ))
}

fn parse_tailscale_outbound(
    p: &crate::profile::ParsedProxy,
    profile: Option<&Profile>,
) -> Result<Outbound> {
    let section_name = param_str(p, "section-name")
        .filter(|value| !value.is_empty())
        .context("tailscale missing section-name")?;
    let profile = profile
        .context("tailscale runtime construction requires its referenced profile section")?;
    Ok(Outbound::Tailscale(
        crate::runtime::outbound::tailscale::config_from_profile(profile, &section_name)?,
    ))
}

fn outbound_from_parsed(
    p: &crate::profile::ParsedProxy,
    keystore: &KeystoreStore,
    profile: Option<&Profile>,
) -> Result<Outbound> {
    let t = p.type_name.to_ascii_lowercase();
    let uses_tls = match t.as_str() {
        "https" | "socks5-tls" | "trojan" | "anytls" | "hysteria2" | "tuic" | "tuic-v5"
        | "h2-connect" | "trust-tunnel" | "masque" => true,
        "vmess" | "vless" => param_str(p, "sni").is_some() || param_bool(p, &["tls"]),
        _ => false,
    };
    let client_identity = match param_str(p, "client-cert") {
        Some(name) if uses_tls => Some(keystore.client_identity(&name)?),
        Some(_) => bail!(
            "client-cert is only valid for a TLS or QUIC policy, not `{}`",
            p.type_name
        ),
        None => None,
    };
    match t.as_str() {
        "direct" => Ok(Outbound::Direct),
        "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif" => Ok(Outbound::Reject(
            crate::runtime::reject::RejectPolicy::from_proxy_type(&t)
                .expect("matched REJECT alias type must have a policy mapping"),
        )),
        "http" | "https" => parse_http_outbound(p, t == "https", client_identity),
        "socks5" | "socks5-tls" => parse_socks5_outbound(p, t == "socks5-tls", client_identity),
        "ss" => parse_shadowsocks_outbound(p),
        "trojan" => parse_trojan_outbound(p, client_identity),
        "snell" => parse_snell_outbound(p),
        "anytls" => parse_anytls_outbound(p, client_identity),
        "hysteria2" => parse_hysteria2_outbound(p, client_identity),
        "h2-connect" | "trust-tunnel" => parse_h2_connect_outbound(p, client_identity),
        "masque" => parse_masque_outbound(p, client_identity),
        "vmess" => parse_vmess_outbound(p, client_identity),
        "vless" => parse_vless_outbound(p, uses_tls, client_identity),
        "tuic" | "tuic-v5" => parse_tuic_outbound(p, &t, client_identity),
        "ssh" => parse_ssh_outbound(p, keystore),
        "wireguard" => parse_wireguard_outbound(p, profile, keystore),
        "tailscale" => parse_tailscale_outbound(p, profile),
        "external" => Ok(Outbound::External(
            crate::runtime::outbound::external::ExternalConfig::from_parsed(p)?,
        )),
        other => bail!("runtime does not support proxy type `{other}` yet"),
    }
}
