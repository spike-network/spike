//! HTTP proxy header declarations use semicolon-separated `Name: value` pairs.
//! Editor parsing and serialization preserve duplicates and random templates;
//! only `parse_and_expand` evaluates templates for a runtime connection.

use anyhow::{Context, Result, bail};
use rand::RngExt;

const MAX_RANDOM_STRING_LENGTH: usize = 8 * 1024;
const URL_SAFE_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHeader {
    pub name: String,
    pub value: String,
}

pub fn parse_and_expand(raw: Option<&str>) -> Result<Vec<ProxyHeader>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    parse_for_editor(raw)?
        .into_iter()
        .map(|mut header| {
            header.value = expand_random_strings(&header.value)?;
            Ok(header)
        })
        .collect()
}

/// Parse declarations without evaluating random placeholders or changing row order.
pub fn parse_for_editor(raw: &str) -> Result<Vec<ProxyHeader>> {
    raw.split(';')
        .filter(|part| !part.trim().is_empty())
        .map(|part| {
            let (name, value) = part
                .split_once(':')
                .context("proxy header must use `Name: value` syntax")?;
            let name = name.trim();
            let value = value.trim();
            validate_name(name)?;
            validate_value(value)?;
            visit_random_strings(value, |_| Ok(String::new()))?;
            Ok(ProxyHeader {
                name: name.to_string(),
                value: value.to_string(),
            })
        })
        .collect()
}

pub fn serialize_for_editor(headers: &[ProxyHeader]) -> Result<String> {
    headers
        .iter()
        .map(|header| {
            let name = header.name.trim();
            let value = header.value.trim();
            validate_name(name)?;
            validate_value(&header.value)?;
            if value.contains(';') {
                bail!("proxy header value cannot contain the header separator");
            }
            visit_random_strings(value, |_| Ok(String::new()))?;
            Ok(format!("{name}: {value}"))
        })
        .collect::<Result<Vec<_>>>()
        .map(|rows| rows.join(";"))
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        bail!("invalid proxy header name `{name}`");
    }
    Ok(())
}

fn validate_value(value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        bail!("invalid control byte in proxy header value");
    }
    Ok(())
}

fn expand_random_strings(value: &str) -> Result<String> {
    visit_random_strings(value, |(minimum, maximum)| {
        let length = rand::rng().random_range(minimum..=maximum);
        let mut rng = rand::rng();
        Ok((0..length)
            .map(|_| URL_SAFE_ALPHABET[rng.random_range(0..URL_SAFE_ALPHABET.len())] as char)
            .collect())
    })
}

fn visit_random_strings(
    value: &str,
    mut replacement: impl FnMut((usize, usize)) -> Result<String>,
) -> Result<String> {
    const PREFIX: &str = "<random-string(";
    let mut remaining = value;
    let mut output = String::with_capacity(value.len());
    while let Some(start) = remaining.find(PREFIX) {
        output.push_str(&remaining[..start]);
        let expression = &remaining[start + PREFIX.len()..];
        let end = expression
            .find(")>")
            .context("unterminated random-string placeholder")?;
        output.push_str(&replacement(random_bounds(&expression[..end])?)?);
        remaining = &expression[end + 2..];
    }
    output.push_str(remaining);
    Ok(output)
}

fn random_bounds(expression: &str) -> Result<(usize, usize)> {
    let (minimum, maximum) = if let Some((minimum, maximum)) = expression.split_once('-') {
        (
            parse_length(minimum)?,
            parse_length(maximum).context("invalid random-string maximum")?,
        )
    } else {
        let length = parse_length(expression)?;
        (length, length)
    };
    if minimum > maximum {
        bail!("random-string minimum exceeds maximum");
    }
    if maximum > MAX_RANDOM_STRING_LENGTH {
        bail!("random-string length exceeds {MAX_RANDOM_STRING_LENGTH}");
    }
    Ok((minimum, maximum))
}

fn parse_length(value: &str) -> Result<usize> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid random-string length `{value}`");
    }
    value
        .parse::<usize>()
        .context("random-string length is out of range")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_preserves_duplicates_colons_empty_values_and_placeholders() {
        let raw =
            " X-Token: mock:first ;X-Token: mock:second;X-Empty:;X-Padding:<random-string(4-8)>";
        let headers = parse_for_editor(raw).unwrap();
        assert_eq!(headers.len(), 4);
        assert_eq!(headers[0].name, headers[1].name);
        assert_eq!(headers[0].value, "mock:first");
        assert_eq!(headers[2].value, "");
        assert_eq!(headers[3].value, "<random-string(4-8)>");
        let serialized = serialize_for_editor(&headers).unwrap();
        assert_eq!(parse_for_editor(&serialized).unwrap(), headers);
        assert!((4..=8).contains(&parse_and_expand(Some(&serialized)).unwrap()[3].value.len()));
    }

    #[test]
    fn editor_rejects_injection_separator_and_invalid_placeholders() {
        for (name, value) in [
            ("Bad Name", "mock"),
            ("X-Test", "mock\r\nInjected: bad"),
            ("X-Test", "mock;X-Other: bad"),
            ("X-Test", "<random-string(9-4)>"),
        ] {
            assert!(
                serialize_for_editor(&[ProxyHeader {
                    name: name.into(),
                    value: value.into()
                }])
                .is_err()
            );
        }
        assert!(parse_for_editor("X-Test:<random-string(9000)>").is_err());
        assert!(parse_for_editor("malformed").is_err());
        assert!(serialize_for_editor(&[]).unwrap().is_empty());
    }

    #[test]
    fn parses_semicolon_headers_and_expands_random_values() {
        let headers = parse_and_expand(Some(
            "X-Client: Surge; X-Fixed: <random-string(12)>;X-Range:<random-string(4-8)>",
        ))
        .unwrap();
        assert_eq!(headers[0].name, "X-Client");
        assert_eq!(headers[0].value, "Surge");
        assert_eq!(headers[1].value.len(), 12);
        assert!((4..=8).contains(&headers[2].value.len()));
        assert!(
            headers[1]
                .value
                .bytes()
                .all(|byte| URL_SAFE_ALPHABET.contains(&byte))
        );
    }

    #[test]
    fn rejects_malformed_headers_and_placeholders() {
        assert!(parse_and_expand(Some("not-a-header")).is_err());
        assert!(parse_and_expand(Some("Bad Name: value")).is_err());
        assert!(parse_and_expand(Some("X: <random-string(9-4)>")).is_err());
        assert!(parse_and_expand(Some("X: <random-string(9000)>")).is_err());
    }
}
