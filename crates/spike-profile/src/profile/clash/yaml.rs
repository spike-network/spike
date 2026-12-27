//! A small YAML document tree with source lines.
//!
//! Scalars keep their source text, so a field is read the way the format's
//! own decoder reads it: `0123` stays `0123` for a password and becomes a
//! number only where a number is expected. Anchors, aliases and `<<` merge
//! keys are resolved; the number of nodes, including alias copies, is bounded.

use granit_parser::{Event, Parser, ScalarStyle};
use std::collections::{HashMap, HashSet};

const MAX_DEPTH: usize = 256;
const MAX_NODES: usize = 2_000_000;
/// Extra scalar storage for anchors and aliases, independent of source size.
const MAX_COPIED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default, Copy, Clone)]
struct Size {
    nodes: usize,
    bytes: usize,
    depth: usize,
}

#[derive(Default)]
struct Budget {
    nodes: usize,
    copied_bytes: usize,
}

impl Budget {
    // Reserve the full subtree before copying it, including the copy held
    // for a newly declared anchor. Aliases can add depth without a frame.
    fn reserve(&mut self, size: Size, depth: usize, line: usize) -> Result<(), YamlError> {
        if depth + size.depth > MAX_DEPTH {
            return Err(too_deep(line));
        }
        self.nodes += size.nodes;
        self.copied_bytes += size.bytes;
        if self.nodes > MAX_NODES || self.copied_bytes > MAX_COPIED_BYTES {
            return Err(YamlError {
                line,
                message: format!(
                    "the YAML document expands beyond {MAX_NODES} values or {MAX_COPIED_BYTES} copied bytes"
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Node {
    /// One-based source line where the value is written or referenced.
    pub line: usize,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Kind {
    Scalar { text: String, plain: bool },
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct YamlError {
    pub line: usize,
    pub message: String,
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entries()?
            .iter()
            .find(|(name, _)| name.scalar() == Some(key))
            .map(|(_, value)| value)
    }

    pub fn entries(&self) -> Option<&[(Node, Node)]> {
        match &self.kind {
            Kind::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn items(&self) -> Option<&[Node]> {
        match &self.kind {
            Kind::Seq(items) => Some(items),
            _ => None,
        }
    }

    /// Scalar text, including an empty or null scalar.
    pub fn scalar(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar { text, .. } => Some(text),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(
            &self.kind,
            Kind::Scalar { text, plain: true } if matches!(text.as_str(), "" | "~" | "null" | "Null" | "NULL")
        )
    }

    /// Non-null scalar text.
    pub fn text(&self) -> Option<&str> {
        if self.is_null() { None } else { self.scalar() }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.kind {
            Kind::Scalar { text, .. } => match text.as_str() {
                "true" | "True" | "TRUE" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Some(true),
                "false" | "False" | "FALSE" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => {
                    Some(false)
                }
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        let text = self.text()?.trim();
        let text = text.strip_prefix('+').unwrap_or(text);
        if let Some(hex) = text.strip_prefix("0x") {
            return u64::from_str_radix(hex, 16).ok();
        }
        if let Some(octal) = text.strip_prefix("0o") {
            return u64::from_str_radix(octal, 8).ok();
        }
        text.parse().ok()
    }

    pub fn as_u16(&self) -> Option<u16> {
        self.as_u64().and_then(|value| u16::try_from(value).ok())
    }

    /// A short description of the value kind for error messages.
    pub fn kind_name(&self) -> &'static str {
        match &self.kind {
            Kind::Scalar { .. } if self.is_null() => "null",
            Kind::Scalar { .. } => "a scalar",
            Kind::Seq(_) => "a list",
            Kind::Map(_) => "a mapping",
        }
    }

    fn size(&self) -> Size {
        let mut size = Size {
            nodes: 1,
            ..Size::default()
        };
        let mut add = |child: &Node| {
            let child = child.size();
            size.nodes += child.nodes;
            size.bytes += child.bytes;
            size.depth = size.depth.max(child.depth);
        };
        match &self.kind {
            Kind::Scalar { text, .. } => {
                size.bytes = text.len();
                return size;
            }
            Kind::Seq(items) => items.iter().for_each(add),
            Kind::Map(entries) => {
                for (key, value) in entries {
                    add(key);
                    add(value);
                }
            }
        }
        size.depth += 1;
        size
    }
}

enum Frame {
    Seq {
        line: usize,
        anchor: usize,
        items: Vec<Node>,
    },
    Map {
        line: usize,
        anchor: usize,
        entries: Vec<(Node, Node)>,
        key: Option<Node>,
        /// The line of each plain key, to reject a repeated one.
        lines: HashMap<String, usize>,
    },
}

/// Parse the first YAML document. An empty stream yields `None`.
pub(crate) fn load(text: &str) -> Result<Option<Node>, YamlError> {
    let options = granit_parser::options! { emit_comments: false };
    let mut parser = Parser::new_from_str_with_options(text, options);
    let mut stack: Vec<Frame> = Vec::new();
    let mut anchors: HashMap<usize, (Node, Size)> = HashMap::new();
    let mut budget = Budget::default();
    let mut root = None;
    let mut documents = 0usize;
    loop {
        let (event, span) = match parser.next() {
            Some(Ok(next)) => next,
            Some(Err(error)) => {
                return Err(YamlError {
                    line: error.marker().line().max(1),
                    message: format!("invalid YAML: {}", error.info()),
                });
            }
            None => break,
        };
        let line = span.start.line().max(1);
        let alias = matches!(event, Event::Alias(_));
        let (node, anchor) = match event {
            Event::StreamStart | Event::Comment(..) | Event::DocumentEnd => continue,
            Event::StreamEnd => break,
            Event::DocumentStart(..) => {
                documents += 1;
                if documents > 1 {
                    return Err(YamlError {
                        line,
                        message: "a configuration must hold a single YAML document".into(),
                    });
                }
                continue;
            }
            Event::Scalar(value, style, anchor, tag) => {
                let tagged_text = tag
                    .as_deref()
                    .is_some_and(|tag| tag.suffix() == "str" && tag.handle().ends_with(':'));
                let node = Node {
                    line,
                    kind: Kind::Scalar {
                        text: value.into_owned(),
                        plain: style == ScalarStyle::Plain && !tagged_text,
                    },
                };
                (node, anchor)
            }
            Event::Alias(anchor) => {
                let (saved, size) = anchors.get(&anchor).ok_or_else(|| YamlError {
                    line,
                    message: "unknown YAML alias".into(),
                })?;
                budget.reserve(*size, stack.len(), line)?;
                let mut node = saved.clone();
                node.line = line;
                (node, 0)
            }
            Event::SequenceStart(_, anchor, _) => {
                push_frame(
                    &mut stack,
                    Frame::Seq {
                        line,
                        anchor,
                        items: Vec::new(),
                    },
                    line,
                )?;
                continue;
            }
            Event::MappingStart(_, anchor, _) => {
                push_frame(
                    &mut stack,
                    Frame::Map {
                        line,
                        anchor,
                        entries: Vec::new(),
                        key: None,
                        lines: HashMap::new(),
                    },
                    line,
                )?;
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match stack.pop() {
                Some(Frame::Seq {
                    line,
                    anchor,
                    items,
                }) => (
                    Node {
                        line,
                        kind: Kind::Seq(items),
                    },
                    anchor,
                ),
                Some(Frame::Map {
                    line,
                    anchor,
                    entries,
                    ..
                }) => (
                    Node {
                        line,
                        kind: Kind::Map(merge_keys(entries)?),
                    },
                    anchor,
                ),
                None => {
                    return Err(YamlError {
                        line,
                        message: "unbalanced YAML structure".into(),
                    });
                }
            },
            // Events a later parser version adds carry no data kept here.
            _ => continue,
        };
        if !alias {
            budget.reserve(
                Size {
                    nodes: 1,
                    ..Size::default()
                },
                stack.len(),
                line,
            )?;
        }
        if anchor != 0 {
            let size = node.size();
            budget.reserve(size, stack.len(), node.line)?;
            anchors.insert(anchor, (node.clone(), size));
        }
        match stack.last_mut() {
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map {
                entries,
                key,
                lines,
                ..
            }) => match key.take() {
                None => *key = Some(node),
                Some(name) => {
                    if !is_merge_key(&name)
                        && let Some(text) = name.scalar()
                        && let Some(earlier) = lines.insert(text.to_string(), name.line)
                    {
                        return Err(YamlError {
                            line: name.line,
                            message: format!(
                                "the key `{text}` is already defined on line {earlier}"
                            ),
                        });
                    }
                    entries.push((name, node));
                }
            },
            None => root = Some(node),
        }
    }
    Ok(root)
}

fn push_frame(stack: &mut Vec<Frame>, frame: Frame, line: usize) -> Result<(), YamlError> {
    // The parser bounds nesting; this keeps the tree shallow enough to walk.
    if stack.len() >= MAX_DEPTH {
        return Err(too_deep(line));
    }
    stack.push(frame);
    Ok(())
}

fn too_deep(line: usize) -> YamlError {
    YamlError {
        line,
        message: "YAML nesting is too deep".into(),
    }
}

fn is_merge_key(key: &Node) -> bool {
    matches!(&key.kind, Kind::Scalar { text, plain: true } if text == "<<")
}

/// Apply `<<` merge keys: explicit keys win, then earlier merge sources.
fn merge_keys(entries: Vec<(Node, Node)>) -> Result<Vec<(Node, Node)>, YamlError> {
    if !entries.iter().any(|(key, _)| is_merge_key(key)) {
        return Ok(entries);
    }
    let mut merged = Vec::with_capacity(entries.len());
    let mut sources = Vec::new();
    for (key, value) in entries {
        if is_merge_key(&key) {
            match value.kind {
                Kind::Map(source) => sources.push(source),
                Kind::Seq(items) => {
                    for item in items {
                        match item.kind {
                            Kind::Map(source) => sources.push(source),
                            _ => {
                                return Err(YamlError {
                                    line: item.line,
                                    message: "a `<<` merge list must hold mappings".into(),
                                });
                            }
                        }
                    }
                }
                _ => {
                    return Err(YamlError {
                        line: key.line,
                        message: "a `<<` merge key must reference a mapping".into(),
                    });
                }
            }
        } else {
            merged.push((key, value));
        }
    }
    let mut seen: HashSet<_> = merged
        .iter()
        .map(|(key, _)| key.scalar().map(str::to_owned))
        .collect();
    for source in sources {
        for (key, value) in source {
            if seen.insert(key.scalar().map(str::to_owned)) {
                merged.push((key, value));
            }
        }
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(node: &Node) -> &str {
        node.scalar().unwrap()
    }

    #[test]
    fn keeps_scalar_text_lines_and_flow_collections() {
        let doc = load("a: 0123\nb: 'x'\nlist: [1, two]\nmap: {k: v}\nempty:\n")
            .unwrap()
            .unwrap();
        let a = doc.get("a").unwrap();
        assert_eq!((scalar(a), a.line, a.as_u64()), ("0123", 1, Some(123)));
        assert_eq!(scalar(doc.get("b").unwrap()), "x");
        let list = doc.get("list").unwrap().items().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].line, 3);
        assert_eq!(scalar(doc.get("map").unwrap().get("k").unwrap()), "v");
        assert!(doc.get("empty").unwrap().is_null());
        assert!(load("").unwrap().is_none());
    }

    #[test]
    fn resolves_anchors_aliases_and_merge_keys() {
        let doc =
            load("base: &b {type: ss, port: 1, cipher: x}\nnode:\n  <<: *b\n  port: 2\nref: *b\n")
                .unwrap()
                .unwrap();
        let node = doc.get("node").unwrap();
        assert_eq!(scalar(node.get("port").unwrap()), "2");
        assert_eq!(scalar(node.get("cipher").unwrap()), "x");
        let reference = doc.get("ref").unwrap();
        assert_eq!(reference.line, 5);
        assert_eq!(scalar(reference.get("type").unwrap()), "ss");
    }

    #[test]
    fn checks_expanded_alias_depth_and_copy_cost() {
        let mut yaml = String::from("a0: &a0 [x]\n");
        for level in 1..MAX_DEPTH {
            yaml.push_str(&format!("a{level}: &a{level} [*a{}]\n", level - 1));
        }
        let err = load(&yaml).unwrap_err();
        assert_eq!(err.line, MAX_DEPTH);
        assert!(err.message.contains("too deep"));

        let map = load("a: [bc, 'é']").unwrap().unwrap();
        let size = map.size();
        assert_eq!((size.nodes, size.bytes, size.depth), (5, 5, 2));
        let mut budget = Budget {
            copied_bytes: MAX_COPIED_BYTES - size.bytes,
            ..Budget::default()
        };
        budget.reserve(size, 0, 1).unwrap();
        assert_eq!(budget.reserve(size, 0, 2).unwrap_err().line, 2);
    }

    #[test]
    fn merge_keeps_first_source_and_explicit_values() {
        let doc = load("<<: [{a: first, b: first}, {a: second, c: last}]\nb: explicit")
            .unwrap()
            .unwrap();
        assert_eq!(scalar(doc.get("a").unwrap()), "first");
        assert_eq!(scalar(doc.get("b").unwrap()), "explicit");
        assert_eq!(scalar(doc.get("c").unwrap()), "last");
    }

    #[test]
    fn rejects_duplicates_extra_documents_and_alias_bombs() {
        assert!(
            load("a: 1\na: 2\n")
                .unwrap_err()
                .message
                .contains("already defined")
        );
        assert_eq!(load("a: 1\n---\nb: 2\n").unwrap_err().line, 2);
        assert!(load("a: [").is_err());
        let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for level in 1..8 {
            let previous = level - 1;
            bomb.push_str(&format!(
                "a{level}: &a{level} [*a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}]\n"
            ));
        }
        assert!(load(&bomb).unwrap_err().message.contains("expands"));
    }
}
