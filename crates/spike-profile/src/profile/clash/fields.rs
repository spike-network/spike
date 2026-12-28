//! Reads the fields of one YAML mapping and reports those left unread.

use std::collections::HashSet;

use super::yaml::Node;

/// Reads fields of one mapping and remembers which were read.
pub(super) struct Fields<'a> {
    node: &'a Node,
    prefix: &'static str,
    used: HashSet<&'static str>,
}

impl<'a> Fields<'a> {
    pub(super) fn new(node: &'a Node, prefix: &'static str) -> Result<Self, String> {
        if node.entries().is_none() {
            return Err(format!(
                "{} must be a mapping, not {}",
                if prefix.is_empty() {
                    "the entry"
                } else {
                    prefix.trim_end_matches('.')
                },
                node.kind_name()
            ));
        }
        Ok(Self {
            node,
            prefix,
            used: HashSet::new(),
        })
    }

    pub(super) fn get(&mut self, key: &'static str) -> Option<&'a Node> {
        self.used.insert(key);
        self.peek(key)
    }

    /// A field's value, without counting it as read.
    pub(super) fn peek(&self, key: &str) -> Option<&'a Node> {
        self.node.get(key).filter(|value| !value.is_null())
    }

    /// Whether at least one of the settings read was present in the mapping.
    pub(super) fn has_recognized_key(&self) -> bool {
        self.node
            .entries()
            .unwrap_or_default()
            .iter()
            .any(|(key, _)| key.scalar().is_some_and(|key| self.used.contains(key)))
    }

    // Both policy-path and RULE-SET infer transport from the reference.
    // A mismatched field must not change a download into a local read or vice versa.
    pub(super) fn provider_url(&mut self) -> Result<&'a str, String> {
        let url = self.require("url")?.trim();
        if !crate::profile::document::looks_like_url(url) || url::Url::parse(url).is_err() {
            return Err("the `url` must be an HTTP or HTTPS address".into());
        }
        Ok(url)
    }

    pub(super) fn provider_path(&mut self) -> Result<&'a str, String> {
        let path = self.require("path")?.trim();
        if crate::profile::document::looks_like_url(path) {
            return Err("the `path` must be a local file".into());
        }
        Ok(path)
    }

    /// Counts fields as read: options that have no effect on the definition.
    pub(super) fn ignore(&mut self, keys: impl IntoIterator<Item = &'static str>) {
        self.used.extend(keys);
    }

    pub(super) fn label(&self, key: &str) -> String {
        format!("`{}{key}`", self.prefix)
    }

    pub(super) fn str(&mut self, key: &'static str) -> Result<Option<&'a str>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value.scalar().map(Some).ok_or_else(|| {
                format!(
                    "{} must be a string, not {}",
                    self.label(key),
                    value.kind_name()
                )
            }),
        }
    }

    pub(super) fn nonempty(&mut self, key: &'static str) -> Result<Option<&'a str>, String> {
        Ok(self.str(key)?.filter(|value| !value.trim().is_empty()))
    }

    pub(super) fn require(&mut self, key: &'static str) -> Result<&'a str, String> {
        self.nonempty(key)?
            .ok_or_else(|| format!("{} is required", self.label(key)))
    }

    pub(super) fn bool(&mut self, key: &'static str) -> Result<Option<bool>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_bool()
                .map(Some)
                .ok_or_else(|| format!("{} must be true or false", self.label(key))),
        }
    }

    pub(super) fn flag(&mut self, key: &'static str) -> Result<bool, String> {
        Ok(self.bool(key)?.unwrap_or(false))
    }

    pub(super) fn port(&mut self, key: &'static str) -> Result<Option<u16>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_u16()
                .filter(|port| *port != 0)
                .map(Some)
                .ok_or_else(|| format!("{} must be a port number", self.label(key))),
        }
    }

    pub(super) fn number(&mut self, key: &'static str) -> Result<Option<u64>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| format!("{} must be a whole number", self.label(key))),
        }
    }

    /// A list of strings; a single string is read as a comma-separated list.
    pub(super) fn list(&mut self, key: &'static str) -> Result<Vec<&'a str>, String> {
        match self.get(key) {
            None => Ok(Vec::new()),
            Some(value) => match value.items() {
                Some(items) => items
                    .iter()
                    .filter(|item| !item.is_null())
                    .map(|item| {
                        item.scalar()
                            .map(str::trim)
                            .ok_or_else(|| format!("{} must be a list of strings", self.label(key)))
                    })
                    .collect(),
                None => Ok(value
                    .scalar()
                    .ok_or_else(|| format!("{} must be a list of strings", self.label(key)))?
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .collect()),
            },
        }
    }

    pub(super) fn map(
        &mut self,
        key: &'static str,
        prefix: &'static str,
    ) -> Result<Option<Self>, String> {
        self.get(key)
            .map(|value| Fields::new(value, prefix))
            .transpose()
    }

    /// Reports every field that was not read.
    pub(super) fn finish(self, notes: &mut Vec<String>) {
        notes.extend(self.unread().into_iter().map(|(_, note)| note));
    }

    /// Every field that was not read, with its line.
    pub(super) fn unread(self) -> Vec<(usize, String)> {
        let mut notes = Vec::new();
        for (key, value) in self.node.entries().unwrap_or_default() {
            let Some(name) = key.scalar() else { continue };
            // An option switched off is the same as one left out.
            if !self.used.contains(name) && !value.is_null() && value.as_bool() != Some(false) {
                notes.push((
                    key.line,
                    format!(
                        "the `{}{name}` option is not supported and is ignored",
                        self.prefix
                    ),
                ));
            }
        }
        notes
    }
}
