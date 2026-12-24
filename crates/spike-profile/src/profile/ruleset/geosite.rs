//! Reads domain-list databases in the protobuf `GeoSiteList` format used by
//! `geosite.dat` files, so `GEOSITE,CATEGORY,POLICY` can expand into domain
//! rules.
//!
//! The format is
//!
//! ```text
//! GeoSiteList { repeated GeoSite entry = 1; }
//! GeoSite     { string country_code = 1; repeated Domain domain = 2; }
//! Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
//! Attribute   { string key = 1; oneof { bool bool_value = 2; int64 int_value = 3; } }
//! Type        { Plain = 0; Regex = 1; Domain = 2; Full = 3; }
//! ```
//!
//! Only the category names are read up front; a category's domains are read
//! when a rule asks for it.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

/// How one database entry matches a hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoSiteKind {
    /// `Plain`: the value appears anywhere in the hostname.
    Keyword,
    /// `Regex`: the pattern matches the hostname.
    Regex,
    /// `Domain`: the hostname is the value or one of its subdomains.
    Suffix,
    /// `Full`: the hostname is exactly the value.
    Full,
}

impl GeoSiteKind {
    /// The rule type with the same matching.
    pub fn rule_type(self) -> &'static str {
        match self {
            Self::Keyword => "DOMAIN-KEYWORD",
            Self::Regex => "DOMAIN-REGEX",
            Self::Suffix => "DOMAIN-SUFFIX",
            Self::Full => "DOMAIN",
        }
    }

    fn from_wire(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Keyword),
            1 => Some(Self::Regex),
            2 => Some(Self::Suffix),
            3 => Some(Self::Full),
            _ => None,
        }
    }

    fn to_wire(self) -> u64 {
        match self {
            Self::Keyword => 0,
            Self::Regex => 1,
            Self::Suffix => 2,
            Self::Full => 3,
        }
    }
}

/// One entry of a category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoSiteDomain {
    pub kind: GeoSiteKind,
    pub value: String,
}

/// A decoded database. Cloning shares the bytes.
#[derive(Debug, Clone)]
pub struct GeoSiteDatabase {
    bytes: Arc<[u8]>,
    /// Lowercase category name → byte range of its `GeoSite` message. The
    /// first entry wins when a name repeats.
    categories: Arc<HashMap<String, Range<usize>>>,
}

impl GeoSiteDatabase {
    /// Indexes the categories of a database.
    pub fn decode(bytes: impl Into<Arc<[u8]>>) -> Result<Self, String> {
        let bytes: Arc<[u8]> = bytes.into();
        let mut categories = HashMap::new();
        let mut list = Reader::new(&bytes, 0..bytes.len());
        while let Some(field) = list.field()? {
            let Field::Bytes(range) = field.value else {
                continue;
            };
            if field.number != 1 {
                continue;
            }
            let mut entry = Reader::new(&bytes, range.clone());
            let mut code = None;
            while let Some(field) = entry.field()? {
                if field.number == 1
                    && let Field::Bytes(name) = field.value
                {
                    code = Some(text(&bytes, name, "category name")?);
                }
            }
            let code = code.unwrap_or_default().trim().to_ascii_lowercase();
            if !code.is_empty() {
                categories.entry(code).or_insert(range);
            }
        }
        Ok(Self {
            bytes,
            categories: Arc::new(categories),
        })
    }

    /// The bytes the database was read from.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of distinct categories.
    pub fn category_count(&self) -> usize {
        self.categories.len()
    }

    /// The entries of a category, compared ignoring ASCII case, that carry
    /// every attribute in `attributes` (also compared ignoring ASCII case).
    /// `None` when the category is not in the database.
    pub fn domains(
        &self,
        category: &str,
        attributes: &[String],
    ) -> Option<Result<Vec<GeoSiteDomain>, String>> {
        let range = self
            .categories
            .get(&category.trim().to_ascii_lowercase())?
            .clone();
        Some(self.read_domains(range, attributes))
    }

    fn read_domains(
        &self,
        range: Range<usize>,
        attributes: &[String],
    ) -> Result<Vec<GeoSiteDomain>, String> {
        let bytes = &self.bytes;
        let mut domains = Vec::new();
        let mut entry = Reader::new(bytes, range);
        while let Some(field) = entry.field()? {
            let Field::Bytes(range) = field.value else {
                continue;
            };
            if field.number != 2 {
                continue;
            }
            let mut domain = Reader::new(bytes, range);
            let mut kind = 0;
            let mut value = None;
            let mut keys = Vec::new();
            while let Some(field) = domain.field()? {
                match (field.number, field.value) {
                    (1, Field::Varint(number)) => kind = number,
                    (2, Field::Bytes(range)) => value = Some(text(bytes, range, "domain")?),
                    (3, Field::Bytes(range)) => {
                        let mut attribute = Reader::new(bytes, range);
                        while let Some(field) = attribute.field()? {
                            if let (1, Field::Bytes(range)) = (field.number, field.value) {
                                keys.push(text(bytes, range, "attribute")?);
                            }
                        }
                    }
                    _ => {}
                }
            }
            let kind = GeoSiteKind::from_wire(kind)
                .ok_or_else(|| format!("the database has an unknown domain type {kind}"))?;
            if !attributes
                .iter()
                .all(|wanted| keys.iter().any(|key| key.eq_ignore_ascii_case(wanted)))
            {
                continue;
            }
            domains.push(GeoSiteDomain {
                kind,
                value: value.unwrap_or_default().to_owned(),
            });
        }
        Ok(domains)
    }
}

/// One database entry to encode: its kind, value and attributes.
pub type GeoSiteEntry<'a> = (GeoSiteKind, &'a str, &'a [&'a str]);

/// Writes categories in the database format, as `(name, entries)`. Used to
/// build databases for tests and tools.
pub fn encode_geosite_list(categories: &[(&str, &[GeoSiteEntry<'_>])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (name, domains) in categories {
        let mut entry = Vec::new();
        put_bytes(&mut entry, 1, name.as_bytes());
        for (kind, value, attributes) in *domains {
            let mut domain = Vec::new();
            put_varint(&mut domain, 1 << 3);
            put_varint(&mut domain, kind.to_wire());
            put_bytes(&mut domain, 2, value.as_bytes());
            for attribute in *attributes {
                let mut message = Vec::new();
                put_bytes(&mut message, 1, attribute.as_bytes());
                put_varint(&mut message, 2 << 3);
                put_varint(&mut message, 1);
                put_bytes(&mut domain, 3, &message);
            }
            put_bytes(&mut entry, 2, &domain);
        }
        put_bytes(&mut list, 1, &entry);
    }
    list
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_bytes(out: &mut Vec<u8>, number: u64, bytes: &[u8]) {
    put_varint(out, (number << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn text<'a>(bytes: &'a [u8], range: Range<usize>, what: &str) -> Result<&'a str, String> {
    std::str::from_utf8(&bytes[range])
        .map_err(|_| format!("the database has a {what} that is not UTF-8"))
}

struct FieldValue {
    number: u64,
    value: Field,
}

enum Field {
    Varint(u64),
    Bytes(Range<usize>),
    Fixed,
}

/// Reads the fields of one protobuf message.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], range: Range<usize>) -> Self {
        Self {
            bytes,
            at: range.start,
            end: range.end,
        }
    }

    fn field(&mut self) -> Result<Option<FieldValue>, String> {
        if self.at >= self.end {
            return Ok(None);
        }
        let key = self.varint()?;
        let number = key >> 3;
        let value = match key & 7 {
            0 => Field::Varint(self.varint()?),
            1 => {
                self.skip(8)?;
                Field::Fixed
            }
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| truncated())?;
                let start = self.at;
                self.skip(len)?;
                Field::Bytes(start..self.at)
            }
            5 => {
                self.skip(4)?;
                Field::Fixed
            }
            wire => {
                return Err(format!(
                    "the database has an unsupported field encoding {wire}"
                ));
            }
        };
        Ok(Some(FieldValue { number, value }))
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.bytes[..self.end].get(self.at).ok_or_else(truncated)?;
            self.at += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("the database has a number that is too long".into())
    }

    fn skip(&mut self, len: usize) -> Result<(), String> {
        let at = self.at.checked_add(len).filter(|at| *at <= self.end);
        self.at = at.ok_or_else(truncated)?;
        Ok(())
    }
}

fn truncated() -> String {
    "the database ends in the middle of an entry".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> GeoSiteDatabase {
        GeoSiteDatabase::decode(encode_geosite_list(&[
            (
                "MEDIA",
                &[
                    (GeoSiteKind::Full, "full.example.test", &[]),
                    (GeoSiteKind::Suffix, "video.example.test", &["cn"]),
                    (GeoSiteKind::Keyword, "stream", &["ads", "CN"]),
                    (GeoSiteKind::Regex, r"^cdn\d+\.example\.test$", &[]),
                ],
            ),
            ("media", &[(GeoSiteKind::Full, "second.example.test", &[])]),
            ("EMPTY", &[]),
        ]))
        .unwrap()
    }

    #[test]
    fn categories_are_found_ignoring_case_and_the_first_one_wins() {
        let database = sample();
        assert_eq!(database.category_count(), 2);
        let domains = database.domains("Media", &[]).unwrap().unwrap();
        assert_eq!(
            domains
                .iter()
                .map(|domain| (domain.kind.rule_type(), domain.value.as_str()))
                .collect::<Vec<_>>(),
            [
                ("DOMAIN", "full.example.test"),
                ("DOMAIN-SUFFIX", "video.example.test"),
                ("DOMAIN-KEYWORD", "stream"),
                ("DOMAIN-REGEX", r"^cdn\d+\.example\.test$"),
            ]
        );
        assert_eq!(database.domains("empty", &[]).unwrap().unwrap(), []);
        assert!(database.domains("missing", &[]).is_none());
    }

    #[test]
    fn attributes_keep_entries_that_carry_all_of_them() {
        let database = sample();
        let values = |attributes: &[&str]| {
            let attributes: Vec<String> = attributes.iter().map(|a| a.to_string()).collect();
            database
                .domains("media", &attributes)
                .unwrap()
                .unwrap()
                .into_iter()
                .map(|domain| domain.value)
                .collect::<Vec<_>>()
        };
        assert_eq!(values(&["cn"]), ["video.example.test", "stream"]);
        assert_eq!(values(&["CN", "ads"]), ["stream"]);
        assert!(values(&["missing"]).is_empty());
    }

    #[test]
    fn malformed_databases_are_errors() {
        let bytes =
            encode_geosite_list(&[("media", &[(GeoSiteKind::Full, "a.example.test", &[])])]);
        let error = GeoSiteDatabase::decode(bytes[..bytes.len() - 3].to_vec()).unwrap_err();
        assert!(error.contains("ends in the middle"), "{error}");
        // Field 1 with the group encoding.
        let error = GeoSiteDatabase::decode(vec![0x0b]).unwrap_err();
        assert!(error.contains("unsupported field encoding 3"), "{error}");

        let mut domain = Vec::new();
        put_varint(&mut domain, 1 << 3);
        put_varint(&mut domain, 9);
        let mut entry = Vec::new();
        put_bytes(&mut entry, 1, b"odd");
        put_bytes(&mut entry, 2, &domain);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &entry);
        let database = GeoSiteDatabase::decode(list).unwrap();
        let error = database.domains("odd", &[]).unwrap().unwrap_err();
        assert!(error.contains("unknown domain type 9"), "{error}");
    }

    #[test]
    fn unknown_fields_are_skipped() {
        let mut entry = Vec::new();
        put_varint(&mut entry, (7 << 3) | 5);
        entry.extend_from_slice(&[1, 2, 3, 4]);
        put_bytes(&mut entry, 1, b"extra");
        put_varint(&mut entry, (8 << 3) | 1);
        entry.extend_from_slice(&[0; 8]);
        put_varint(&mut entry, 9 << 3);
        put_varint(&mut entry, 300);
        let mut list = Vec::new();
        put_bytes(&mut list, 1, &entry);
        put_bytes(&mut list, 4, b"ignored");
        let database = GeoSiteDatabase::decode(list).unwrap();
        assert_eq!(database.domains("EXTRA", &[]).unwrap().unwrap(), []);
    }
}
