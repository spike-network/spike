use anyhow::{Context, Result, bail};
use rand::Rng;

const MAX_RANDOM_STRING_LENGTH: usize = 8 * 1024;
const URL_SAFE_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyHeader {
    pub name: String,
    pub value: String,
}

pub(crate) fn parse_and_expand(raw: Option<&str>) -> Result<Vec<ProxyHeader>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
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
            Ok(ProxyHeader {
                name: name.to_string(),
                value: expand_random_strings(value)?,
            })
        })
        .collect()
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
    const PREFIX: &str = "<random-string(";
    let mut remaining = value;
    let mut output = String::with_capacity(value.len());
    while let Some(start) = remaining.find(PREFIX) {
        output.push_str(&remaining[..start]);
        let expression = &remaining[start + PREFIX.len()..];
        let end = expression
            .find(")>")
            .context("unterminated random-string placeholder")?;
        let length = random_length(&expression[..end])?;
        let mut rng = rand::thread_rng();
        for _ in 0..length {
            let index = rng.gen_range(0..URL_SAFE_ALPHABET.len());
            output.push(URL_SAFE_ALPHABET[index] as char);
        }
        remaining = &expression[end + 2..];
    }
    output.push_str(remaining);
    Ok(output)
}

fn random_length(expression: &str) -> Result<usize> {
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
    Ok(rand::thread_rng().gen_range(minimum..=maximum))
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
