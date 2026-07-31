//! Resolve listen addresses from profile `[General]` + CLI overrides.

use crate::profile::{Entry, Profile};
use crate::runtime::general::GeneralSettings;
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct ListenPlan {
    pub host: String,
    /// Mixed HTTP+SOCKS on one port (preferred when set).
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    /// Control API bind host (may differ from data plane).
    pub api_host: String,
    /// Control API port (connections JSON). `None` = disabled.
    pub api_port: Option<u16>,
    /// Optional API password from `http-api` / `external-controller-access`.
    pub api_password: Option<String>,
    /// From `http-api-web-dashboard`.
    pub api_web_dashboard: bool,
}

impl ListenPlan {
    pub fn from_profile_and_cli(
        profile: &Profile,
        cli_host: &str,
        cli_mixed: Option<u16>,
        cli_http: Option<u16>,
        cli_socks: Option<u16>,
        cli_api: Option<u16>,
    ) -> Self {
        let general = GeneralSettings::from_profile(profile);
        let mut mixed = None;
        let mut http = None;
        let mut socks = None;
        let mut host = cli_host.to_string();

        if let Some(section) = profile.first_section("General") {
            for entry in &section.entries {
                let Entry::KeyValue { key, value, .. } = entry else {
                    continue;
                };
                let v = value.trim();
                match key.to_ascii_lowercase().as_str() {
                    "mixed-port" => {
                        if let Ok(p) = v.parse() {
                            mixed = Some(p);
                        }
                    }
                    "port" | "http-port" => {
                        if let Ok(p) = v.parse() {
                            http = Some(p);
                        } else if let Some((h, p)) = split_listen(v) {
                            host = h;
                            http = Some(p);
                        }
                    }
                    "http-listen" | "http-listen-port" => {
                        if let Some((h, p)) = split_listen(v) {
                            host = h;
                            http = Some(p);
                        } else if let Ok(p) = v.parse() {
                            http = Some(p);
                        }
                    }
                    "socks-port" | "socks5-port" | "socks-listen-port" => {
                        if let Ok(p) = v.parse() {
                            socks = Some(p);
                        }
                    }
                    "socks5-listen" => {
                        if let Some((h, p)) = split_listen(v) {
                            host = h;
                            socks = Some(p);
                        } else if let Ok(p) = v.parse() {
                            socks = Some(p);
                        }
                    }
                    _ => {}
                }
            }
        }

        // CLI overrides
        if let Some(p) = cli_mixed {
            mixed = Some(p);
        }
        if let Some(p) = cli_http {
            http = Some(p);
        }
        if let Some(p) = cli_socks {
            socks = Some(p);
        }

        // API: CLI port wins; else conf http-api / external-controller-access.
        // No implicit default port (Surge only enables when configured).
        let (api_host, api_port, api_password) = if let Some(port) = cli_api {
            let ctrl = general.controller();
            (
                ctrl.map(|c| c.host.clone())
                    .unwrap_or_else(|| host.clone()),
                Some(port),
                ctrl.and_then(|c| c.password.clone()),
            )
        } else if let Some(ctrl) = general.controller() {
            (
                ctrl.host.clone(),
                Some(ctrl.port),
                ctrl.password.clone(),
            )
        } else {
            (host.clone(), None, None)
        };

        // If conf has http+socks but no mixed, keep both.
        // If nothing set, default mixed 6152.
        if mixed.is_none() && http.is_none() && socks.is_none() {
            mixed = Some(6152);
        }

        Self {
            host,
            mixed_port: mixed,
            http_port: http,
            socks_port: socks,
            api_host,
            api_port,
            api_password,
            api_web_dashboard: general.http_api_web_dashboard,
        }
    }

    pub fn data_addrs(&self) -> Vec<(SocketAddr, &'static str)> {
        let mut out = Vec::new();
        if let Some(p) = self.mixed_port {
            if let Ok(a) = format!("{}:{}", self.host, p).parse() {
                out.push((a, "mixed"));
            }
        }
        if let Some(p) = self.http_port {
            // Avoid duplicate if same as mixed
            if self.mixed_port != Some(p) {
                if let Ok(a) = format!("{}:{}", self.host, p).parse() {
                    out.push((a, "http"));
                }
            }
        }
        if let Some(p) = self.socks_port {
            if self.mixed_port != Some(p) && self.http_port != Some(p) {
                if let Ok(a) = format!("{}:{}", self.host, p).parse() {
                    out.push((a, "socks"));
                }
            }
        }
        out
    }
}

fn split_listen(v: &str) -> Option<(String, u16)> {
    // host:port or 0.0.0.0:6152
    if let Some((h, p)) = v.rsplit_once(':') {
        if let Ok(port) = p.parse() {
            return Some((h.to_string(), port));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{parse_str, ParseOptions};

    #[test]
    fn ports_from_general() {
        let p = parse_str(
            "[General]\nport = 1235\nsocks-port = 1234\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, Some(9999));
        assert_eq!(plan.http_port, Some(1235));
        assert_eq!(plan.socks_port, Some(1234));
        assert_eq!(plan.api_port, Some(9999));
    }

    #[test]
    fn api_from_http_api_conf() {
        let p = parse_str(
            "[General]\nhttp-api = secret@0.0.0.0:6159\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.api_port, Some(6159));
        assert_eq!(plan.api_host, "0.0.0.0");
        assert_eq!(plan.api_password.as_deref(), Some("secret"));
    }

    #[test]
    fn api_disabled_without_conf_or_cli() {
        let p = parse_str(
            "[General]\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.api_port, None);
    }

    #[test]
    fn listen_port_aliases() {
        let p = parse_str(
            "[General]\nhttp-listen-port = 2080\nsocks-listen-port = 1080\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let plan = ListenPlan::from_profile_and_cli(&p, "127.0.0.1", None, None, None, None);
        assert_eq!(plan.http_port, Some(2080));
        assert_eq!(plan.socks_port, Some(1080));
    }
}
