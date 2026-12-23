//! Reads the `proxies` list of a YAML configuration.

mod proxy;
pub(crate) mod yaml;

use crate::profile::definition::clean_name;
use yaml::Node;

/// A proxy of a YAML `proxies` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedProxy {
    /// The line of the proxy's entry, numbered from 1.
    pub line: usize,
    /// The proxy name, with `=` and control characters replaced; empty when
    /// the entry has none.
    pub name: String,
    /// The proxy definition, or why the entry has none.
    pub definition: Result<String, String>,
    /// Options of the entry that were ignored.
    pub notes: Vec<String>,
}

/// What a text holds, read as a YAML proxy list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YamlProxyList {
    /// The text has no top-level `proxies` key.
    NotYaml,
    /// The text is not a valid YAML proxy list.
    Invalid {
        line: usize,
        error: String,
    },
    Proxies(Vec<ListedProxy>),
}

/// Reads the `proxies` list of a YAML configuration. A `dialer-proxy`
/// becomes `underlying-proxy`, naming another proxy of the profile.
///
/// Only a text with a top-level `proxies:` line is parsed as YAML, so other
/// texts are not parsed twice.
pub fn yaml_proxy_list(text: &str) -> YamlProxyList {
    if !has_proxies_key(text) {
        return YamlProxyList::NotYaml;
    }
    let root = match yaml::load(text) {
        Ok(Some(root)) => root,
        Ok(None) => return YamlProxyList::NotYaml,
        Err(error) => {
            return YamlProxyList::Invalid {
                line: error.line,
                error: error.message,
            };
        }
    };
    let Some(proxies) = root.get("proxies") else {
        return YamlProxyList::NotYaml;
    };
    if proxies.is_null() {
        return YamlProxyList::Proxies(Vec::new());
    }
    let Some(items) = proxies.items() else {
        return YamlProxyList::Invalid {
            line: proxies.line,
            error: format!("`proxies` must be a list, not {}", proxies.kind_name()),
        };
    };
    YamlProxyList::Proxies(
        items
            .iter()
            .filter(|item| !item.is_null())
            .map(listed_proxy)
            .collect(),
    )
}

fn listed_proxy(item: &Node) -> ListedProxy {
    let name = proxy::proxy_name(item).map(clean_name).unwrap_or_default();
    let mut notes = Vec::new();
    let definition = proxy::convert(item).and_then(|converted| {
        notes = converted.notes;
        let mut definition = converted.definition;
        if let Some(underlying) = converted.dialer {
            definition.param("underlying-proxy", &clean_name(&underlying))?;
        }
        if name.is_empty() {
            return Err("the proxy name is empty".into());
        }
        Ok(definition.body())
    });
    ListedProxy {
        line: item.line,
        name,
        definition,
        notes,
    }
}

/// Whether a line of `text` starts the top-level `proxies` key.
fn has_proxies_key(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.lines().any(|line| {
        ["proxies:", "\"proxies\":", "'proxies':"]
            .iter()
            .any(|key| {
                line.strip_prefix(key)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '#', '\r']))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_texts_with_a_top_level_proxies_key() {
        assert_eq!(
            yaml_proxy_list("Node = ss, 192.0.2.1, 1\n"),
            YamlProxyList::NotYaml
        );
        assert_eq!(
            yaml_proxy_list("rules:\n  - MATCH,DIRECT\n"),
            YamlProxyList::NotYaml
        );
        assert_eq!(
            yaml_proxy_list("\u{feff}proxies:\n"),
            YamlProxyList::Proxies(Vec::new())
        );
        assert_eq!(
            yaml_proxy_list("proxies: []\n"),
            YamlProxyList::Proxies(Vec::new())
        );
        let YamlProxyList::Invalid { line, error } = yaml_proxy_list("proxies:\n  - {name: a\n")
        else {
            panic!("expected an error");
        };
        assert!(
            line >= 2 && error.contains("invalid YAML"),
            "{line} {error}"
        );
        assert_eq!(
            yaml_proxy_list("proxies: none\n"),
            YamlProxyList::Invalid {
                line: 1,
                error: "`proxies` must be a list, not a scalar".into()
            }
        );
    }

    #[test]
    fn lists_each_proxy_with_its_line_name_and_outcome() {
        let text = "\
port: 7890
proxies:
  - name: \"Mock = A\"
    type: trojan
    server: proxy.example.test
    port: 443
    password: mock-pass
    dialer-proxy: Relay
  - {name: B, type: vless, server: 192.0.2.1, port: 443, uuid: 00000000-0000-4000-8000-000000000001, flow: xtls-rprx-vision}
  - {name: C, type: ss, server: 192.0.2.2, port: 8388, cipher: aes-128-gcm, password: p, smux: {enabled: true}}
";
        let YamlProxyList::Proxies(list) = yaml_proxy_list(text) else {
            panic!("expected proxies");
        };
        assert_eq!(list.len(), 3);
        assert_eq!((list[0].line, list[0].name.as_str()), (3, "Mock A"));
        assert_eq!(
            list[0].definition.as_deref(),
            Ok("trojan, proxy.example.test, 443, password=mock-pass, underlying-proxy=Relay")
        );
        assert_eq!((list[1].line, list[1].name.as_str()), (9, "B"));
        assert!(list[1].definition.as_ref().unwrap_err().contains("flow"));
        assert_eq!(list[2].notes.len(), 1, "{:?}", list[2].notes);
    }
}
