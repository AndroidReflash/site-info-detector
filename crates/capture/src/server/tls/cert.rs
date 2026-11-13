use anyhow::{Context, Result};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::IpAddr;

pub(crate) fn make_leaf_cert(
    host: &str,
    ca_pem: &str,
    ca_key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let ca_key = KeyPair::from_pem(ca_key_pem).context("parse ca key pem")?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_pem)
        .context("parse ca cert pem")?;
    let ca_cert = ca_params.self_signed(&ca_key).context("recreate ca cert")?;

    let leaf_key = KeyPair::generate().context("generate leaf key")?;
    let mut params =
        CertificateParams::new(Vec::new()).context("leaf cert params")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, host);
    params.distinguished_name = dn;
    params.subject_alt_names = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SanType::IpAddress(ip)],
        Err(_) => vec![SanType::DnsName(
            host.to_string().try_into().context("invalid dns san")?,
        )],
    };
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];

    let cert = params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .context("sign leaf cert")?;

    let cert_der = cert.der().clone();
    let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
    Ok((vec![cert_der], PrivateKeyDer::Pkcs8(key_der)))
}
