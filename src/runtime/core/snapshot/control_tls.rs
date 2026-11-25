//! TLS identity for the TCP control API.

use crate::profile::{Entry, Profile, parse_proxy_body};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Debug, Clone)]
struct Pkcs12Source {
    encoded: String,
    password: String,
}

pub(crate) fn control_tls_config(
    profile: &Profile,
    address: SocketAddr,
) -> Result<Option<Arc<ServerConfig>>> {
    let general = crate::runtime::general::GeneralSettings::from_profile(profile);
    if !general.http_api_tls {
        return Ok(None);
    }
    let source = mitm_ca_source(profile)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(source.encoded.trim())
        .context("[MITM] CA base64 data is invalid")?;
    let keystore = KeyStore::from_pkcs12(&bytes, &source.password, Pkcs12ImportPolicy::Strict)
        .context("[MITM] CA PKCS#12 data or passphrase is invalid")?;
    let mut chains = keystore.entries().filter_map(|(_, entry)| match entry {
        KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
        _ => None,
    });
    let chain = chains
        .next()
        .context("[MITM] CA PKCS#12 contains no private key")?;
    ensure!(
        chains.next().is_none(),
        "[MITM] CA PKCS#12 contains multiple private keys"
    );
    let ca_certificate = chain
        .certs()
        .first()
        .context("[MITM] CA PKCS#12 contains no certificate")?;
    let ca_key = rcgen::KeyPair::try_from(chain.key().as_der().to_vec())
        .context("[MITM] CA private key is unsupported")?;
    let issuer = rcgen::Issuer::from_ca_cert_der(&ca_certificate.as_der().into(), ca_key)
        .context("[MITM] CA certificate is invalid")?;

    let mut params = rcgen::CertificateParams::new(control_certificate_names(address))?;
    // Windows reads a leaf named like its issuer as self-signed and rejects
    // it, so the leaf never keeps the generator's default name.
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, address.ip().to_string());
    let key = rcgen::KeyPair::generate()?;
    let certificate = params.signed_by(&key, &issuer)?;
    let certificate_chain = vec![
        CertificateDer::from(certificate.der().to_vec()),
        CertificateDer::from(ca_certificate.as_der().to_vec()),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_single_cert(certificate_chain, private_key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(Arc::new(config)))
}

fn control_certificate_names(address: SocketAddr) -> Vec<String> {
    let mut names = vec![address.ip().to_string()];
    if address.ip().is_unspecified() {
        names.extend(
            if_addrs::get_if_addrs()
                .unwrap_or_default()
                .into_iter()
                .map(|interface| interface.ip().to_string()),
        );
        names.extend(["127.0.0.1".into(), "::1".into()]);
    }
    names.sort();
    names.dedup();
    names
}

pub(crate) fn control_tls_fingerprint(
    profile: &Profile,
    address: SocketAddr,
) -> Result<blake3::Hash> {
    let config = control_tls_config(profile, address)?
        .context("control TLS fingerprint requested while TLS is disabled")?;
    let source = mitm_ca_source(profile)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(address.ip().to_string().as_bytes());
    hasher.update(&[0]);
    hasher.update(source.encoded.as_bytes());
    hasher.update(&[0]);
    hasher.update(source.password.as_bytes());
    hasher.update(&[0]);
    hasher.update(&(config.alpn_protocols.len() as u64).to_be_bytes());
    Ok(hasher.finalize())
}

fn mitm_ca_source(profile: &Profile) -> Result<Pkcs12Source> {
    let mitm = profile
        .first_section("MITM")
        .context("http-api-tls=true requires a [MITM] section")?;
    let mut inline = None;
    let mut passphrase = None;
    let mut keystore_name = None;
    for entry in &mitm.entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "ca-p12" => inline = Some(value.clone()),
            "ca-passphrase" => passphrase = Some(value.clone()),
            "ca-keystore-name" => keystore_name = Some(value.clone()),
            _ => {}
        }
    }
    if let Some(name) = keystore_name {
        return keystore_source(profile, name.trim());
    }
    let encoded = inline
        .filter(|value| !value.trim().is_empty())
        .context("http-api-tls=true requires [MITM] ca-p12 or ca-keystore-name")?;
    let password = passphrase
        .filter(|value| !value.is_empty())
        .context("[MITM] ca-passphrase must not be empty")?;
    Ok(Pkcs12Source { encoded, password })
}

fn keystore_source(profile: &Profile, name: &str) -> Result<Pkcs12Source> {
    ensure!(
        !name.is_empty(),
        "[MITM] ca-keystore-name must not be empty"
    );
    for section in profile.sections_named("Keystore") {
        for entry in &section.entries {
            let Entry::Named {
                name: item_name,
                body,
                ..
            } = entry
            else {
                continue;
            };
            if !item_name.eq_ignore_ascii_case(name) {
                continue;
            }
            let parsed = parse_proxy_body(&format!("direct,{body}"))
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("keystore item `{item_name}`"))?;
            let kind = parsed
                .params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("type"))
                .map(|(_, value)| value.as_str());
            if kind.is_some_and(|kind| !kind.eq_ignore_ascii_case("p12")) {
                bail!("[MITM] ca-keystore-name `{item_name}` must reference a p12 item");
            }
            let value = |wanted: &str| {
                parsed
                    .params
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
                    .map(|(_, value)| value.clone())
            };
            return Ok(Pkcs12Source {
                encoded: value("base64")
                    .filter(|value| !value.trim().is_empty())
                    .context("CA keystore item is missing base64")?,
                password: value("password")
                    .filter(|value| !value.is_empty())
                    .context("CA keystore item is missing password")?,
            });
        }
    }
    bail!("[MITM] ca-keystore-name references unknown item `{name}`")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn builds_tls_config_from_inline_and_keystore_ca() {
        let (encoded, _) = crate::runtime::policy::test_ca_pkcs12("mock-pass");
        let inline = parse_str(
            &format!(
                "[General]\nhttp-api-tls = true\n[MITM]\nca-p12 = {encoded}\nca-passphrase = mock-pass\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        assert!(
            control_tls_config(&inline, "127.0.0.1:6170".parse().unwrap())
                .unwrap()
                .is_some()
        );

        let keystore = parse_str(
            &format!(
                "[General]\nhttp-api-tls = true\n[MITM]\nca-keystore-name = Control CA\n\
                 [Keystore]\nControl CA = type=p12, base64={encoded}, password=mock-pass\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        assert!(
            control_tls_config(&keystore, "[::1]:6170".parse().unwrap())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn tls_requires_a_usable_ca() {
        let missing =
            parse_str("[General]\nhttp-api-tls = true\n", &ParseOptions::default()).unwrap();
        assert!(control_tls_config(&missing, "127.0.0.1:6170".parse().unwrap()).is_err());
    }
}
