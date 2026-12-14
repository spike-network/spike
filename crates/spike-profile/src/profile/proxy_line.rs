//! A proxy's own `[Proxy]` line, shared with its credentials.
//!
//! The line can be pasted into another profile's `[Proxy]` section or imported
//! like a share link. Proxies whose meaning depends on the rest of their
//! profile have no such line: WireGuard and Tailscale proxies name a section,
//! an external proxy runs a local program, and a proxy that uses a Keystore
//! item names an entry of the profile's `[Keystore]`.

use serde::Serialize;

use crate::profile::{
    Entry, ProfileSectionSourceCatalog, ProxyDefinition, parse_physical_str, proxy_profile_entries,
    serialize_proxy_definition,
};

/// One imported proxy: `name = definition` in a `[Proxy]` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImportedProxy {
    pub name: String,
    pub definition: String,
}

/// The profile line `name = body` for a proxy declared as `name = body`, with
/// its credentials, or why it has none.
pub fn shareable_proxy_line(name: &str, body: &str) -> Result<String, String> {
    let definition = crate::profile::parse_proxy_definition(body)?;
    check_shareable(&definition)?;
    let line = format!("{name} = {}", serialize_proxy_definition(&definition)?);
    // The line must read back as the same proxy.
    match proxy_profile_entries(&format!("[Proxy]\n{line}\n"))?.as_slice() {
        [entry]
            if entry.name == name
                && entry.requirement.is_none()
                && entry.definition.as_ref() == Some(&definition) =>
        {
            Ok(line)
        }
        _ => Err("the proxy name cannot be written on a profile line".into()),
    }
}

/// The shareable line of the proxy `name` in a profile's local sources.
///
/// `catalog` lists the profile's `[Proxy]` sources. A proxy from a managed
/// document, or from a profile that is itself managed, is not shared, and one
/// that only a remote include declares is not found.
pub fn shareable_profile_proxy_line(
    catalog: &ProfileSectionSourceCatalog,
    name: &str,
) -> Result<String, String> {
    if catalog.sources.first().is_some_and(|root| root.read_only) {
        return Err("proxy lines are not copied from a managed profile".into());
    }
    for source in &catalog.sources {
        let Some(document) = catalog
            .documents
            .iter()
            .find(|document| document.path == source.path)
        else {
            continue;
        };
        let profile = parse_physical_str(&document.source).map_err(|error| error.to_string())?;
        let declaration = profile
            .sections
            .iter()
            .filter(|section| section.name == "Proxy")
            .flat_map(|section| &section.entries)
            .find_map(|entry| match entry {
                Entry::Named {
                    name: declared,
                    body,
                    ..
                } if declared == name => Some(body),
                _ => None,
            });
        if let Some(body) = declaration {
            if source.read_only {
                return Err("proxy lines are not copied from a managed profile".into());
            }
            return shareable_proxy_line(name, body);
        }
    }
    Err(format!("the profile does not declare the proxy `{name}`"))
}

/// Imports a pasted `name = body` profile line as a proxy.
pub fn import_proxy_line(line: &str) -> Result<ImportedProxy, String> {
    let entries = proxy_profile_entries(&format!("[Proxy]\n{}\n", line.trim()))
        .map_err(|_| "not a share link or a proxy line".to_string())?;
    let [entry] = entries.as_slice() else {
        return Err("not a share link or a proxy line".into());
    };
    let definition = entry.definition.as_ref().ok_or_else(|| {
        entry
            .error
            .clone()
            .unwrap_or_else(|| "invalid proxy line".into())
    })?;
    check_shareable(definition)?;
    Ok(ImportedProxy {
        name: entry.name.clone(),
        definition: serialize_proxy_definition(definition)?,
    })
}

fn check_shareable(definition: &ProxyDefinition) -> Result<(), String> {
    let protocol = definition.protocol.to_ascii_lowercase();
    match protocol.as_str() {
        "wireguard" | "tailscale" => {
            return Err(format!(
                "a {protocol} proxy depends on its profile section and has no shareable line"
            ));
        }
        "external" => {
            return Err("an external proxy runs a local program and has no shareable line".into());
        }
        "direct" | "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif" => {
            return Err(format!("`{protocol}` is not a proxy server"));
        }
        _ => {}
    }
    let uses_keystore = definition.parameters.iter().any(|(key, _)| {
        key.eq_ignore_ascii_case("client-cert")
            || protocol == "ssh" && key.eq_ignore_ascii_case("private-key")
    });
    if uses_keystore {
        return Err("a proxy that uses a Keystore item has no shareable line".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_carries_credentials_and_reads_back() {
        let line = shareable_proxy_line(
            "Mock Node",
            "trojan,  proxy.example.test, 443, password=mock-secret, sni=proxy.example.test",
        )
        .unwrap();
        assert_eq!(
            line,
            "Mock Node = trojan, proxy.example.test, 443, password=mock-secret, sni=proxy.example.test"
        );
        let imported = import_proxy_line(&line).unwrap();
        assert_eq!(imported.name, "Mock Node");
        assert_eq!(
            imported.definition,
            "trojan, proxy.example.test, 443, password=mock-secret, sni=proxy.example.test"
        );
    }

    #[test]
    fn positional_credentials_stay_on_the_line() {
        assert_eq!(
            shareable_proxy_line(
                "Web",
                "https, proxy.example.test, 443, mock-user, mock-pass"
            )
            .unwrap(),
            "Web = https, proxy.example.test, 443, mock-user, mock-pass"
        );
    }

    #[test]
    fn profile_dependent_proxies_have_no_line() {
        for body in [
            "wireguard, section-name=Office",
            "tailscale, section-name=Tail",
            "external, exec=/usr/local/bin/mock",
            "direct",
            "reject",
            "https, proxy.example.test, 443, client-cert=Item",
            "ssh, proxy.example.test, 22, username=mock-user, private-key=Item",
        ] {
            assert!(shareable_proxy_line("Mock", body).is_err(), "{body}");
            assert!(
                import_proxy_line(&format!("Mock = {body}")).is_err(),
                "{body}"
            );
        }
        // A password is not a Keystore item.
        assert!(
            shareable_proxy_line(
                "Mock",
                "ssh, proxy.example.test, 22, username=mock-user, password=mock-pass"
            )
            .is_ok()
        );
    }

    #[test]
    fn import_drops_comments_and_rejects_other_text() {
        let imported = import_proxy_line(" Mock = socks5, 192.0.2.1, 1080 # note").unwrap();
        assert_eq!(imported.name, "Mock");
        assert_eq!(imported.definition, "socks5, 192.0.2.1, 1080");
        for text in ["", "just text", "[Proxy]", "#!include Other.conf"] {
            assert!(import_proxy_line(text).is_err(), "{text:?}");
        }
    }
}
