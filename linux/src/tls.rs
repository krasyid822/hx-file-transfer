use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::transfer::{hex_decode_32, hex_encode};

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    CertGen(String),
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("invalid fingerprint hex: {0}")]
    InvalidFingerprint(String),
    #[error("invalid pairing URI: {0}")]
    InvalidPairingUri(String),
}

#[derive(Debug, Clone)]
pub struct TlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub fingerprint_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingInfo {
    pub host: String,
    pub port: u16,
    pub fingerprint_hex: String,
    pub device_name: String,
}

/// Computes the lowercase 64-character SHA-256 hex fingerprint of a DER-encoded X.509 certificate.
pub fn compute_cert_fingerprint_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    hex_encode(&arr)
}

/// Generates an ECDSA P-256 self-signed certificate and private key for `device_name`.
pub fn generate_self_signed_identity(device_name: &str) -> Result<TlsIdentity, TlsError> {
    let mut sans = vec!["localhost".to_string()];
    if !device_name.is_empty() && device_name != "localhost" {
        sans.push(device_name.to_string());
    }
    let certified =
        rcgen::generate_simple_self_signed(sans).map_err(|e| TlsError::CertGen(e.to_string()))?;
    let cert_der = certified.cert.der().to_vec();
    let key_der = certified.key_pair.serialize_der();
    let fingerprint_hex = compute_cert_fingerprint_hex(&cert_der);
    Ok(TlsIdentity {
        cert_der,
        key_der,
        fingerprint_hex,
    })
}

fn lanxfer_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    Arc::new(provider)
}

/// Builds a TLS 1.3 `ServerConfig` prioritizing `TLS_AES_128_GCM_SHA256` with
/// in-memory session resumption enabled for parallel worker streams.
pub fn build_server_config(identity: &TlsIdentity) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = lanxfer_crypto_provider();
    let cert = CertificateDer::from(identity.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;

    config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct FingerprintCertVerifier {
    expected_fingerprint: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl FingerprintCertVerifier {
    fn new(expected_fingerprint: [u8; 32]) -> Self {
        Self {
            expected_fingerprint,
            supported: default_provider().signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for FingerprintCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = Sha256::digest(end_entity.as_ref());
        if actual.as_slice() == self.expected_fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(CertificateError::Other(
                rustls::OtherError(Arc::new(TlsError::InvalidFingerprint(
                    "certificate SHA-256 fingerprint mismatch".to_string(),
                ))),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Builds a TLS 1.3 `ClientConfig` pinning `expected_fingerprint_hex` and enabling
/// in-memory session resumption for parallel worker streams.
pub fn build_client_config(expected_fingerprint_hex: &str) -> Result<Arc<ClientConfig>, TlsError> {
    let expected_fingerprint = hex_decode_32(expected_fingerprint_hex)
        .map_err(|e| TlsError::InvalidFingerprint(e.to_string()))?;
    let provider = lanxfer_crypto_provider();
    let verifier = Arc::new(FingerprintCertVerifier::new(expected_fingerprint));

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    config.resumption = rustls::client::Resumption::in_memory_sessions(256);
    Ok(Arc::new(config))
}

/// Derives a deterministic 6-digit pairing PIN from the first 4 bytes (Big-Endian u32)
/// of the 64-char SHA-256 certificate fingerprint hex.
pub fn derive_pairing_pin(fingerprint_hex: &str) -> Result<String, TlsError> {
    let bytes = hex_decode_32(fingerprint_hex)
        .map_err(|e| TlsError::InvalidFingerprint(e.to_string()))?;
    let val = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Ok(format!("{:06}", val % 1_000_000))
}

/// Verifies a 6-digit pairing PIN against a certificate fingerprint.
pub fn verify_pairing_pin(fingerprint_hex: &str, pin: &str) -> bool {
    if pin.len() != 6 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match derive_pairing_pin(fingerprint_hex) {
        Ok(expected) => expected == pin,
        Err(_) => false,
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, TlsError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(TlsError::InvalidPairingUri("truncated percent escape".to_string()));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| TlsError::InvalidPairingUri("invalid UTF-8 escape".to_string()))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| TlsError::InvalidPairingUri("invalid hex escape".to_string()))?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| TlsError::InvalidPairingUri("invalid UTF-8 in pairing URI".to_string()))
}

/// Formats pairing metadata as a `lanxfer://pair?...` QR code URI.
pub fn format_pairing_qr(info: &PairingInfo) -> String {
    format!(
        "lanxfer://pair?host={}&port={}&fp={}&name={}",
        percent_encode(&info.host),
        info.port,
        info.fingerprint_hex.to_lowercase(),
        percent_encode(&info.device_name)
    )
}

/// Parses a `lanxfer://pair?...` QR code URI into `PairingInfo`.
pub fn parse_pairing_qr(uri: &str) -> Result<PairingInfo, TlsError> {
    let query = uri
        .strip_prefix("lanxfer://pair?")
        .ok_or_else(|| TlsError::InvalidPairingUri("missing lanxfer://pair? prefix".to_string()))?;

    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut fp: Option<String> = None;
    let mut name: Option<String> = None;

    for pair in query.split('&') {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| TlsError::InvalidPairingUri("malformed query parameter".to_string()))?;
        match k {
            "host" => host = Some(percent_decode(v)?),
            "port" => {
                let p = v
                    .parse::<u16>()
                    .map_err(|_| TlsError::InvalidPairingUri("invalid port".to_string()))?;
                port = Some(p);
            }
            "fp" => {
                let decoded = v.to_lowercase();
                hex_decode_32(&decoded)
                    .map_err(|e| TlsError::InvalidFingerprint(e.to_string()))?;
                fp = Some(decoded);
            }
            "name" => name = Some(percent_decode(v)?),
            _ => {}
        }
    }

    Ok(PairingInfo {
        host: host.ok_or_else(|| TlsError::InvalidPairingUri("missing host".to_string()))?,
        port: port.ok_or_else(|| TlsError::InvalidPairingUri("missing port".to_string()))?,
        fingerprint_hex: fp.ok_or_else(|| TlsError::InvalidPairingUri("missing fp".to_string()))?,
        device_name: name
            .ok_or_else(|| TlsError::InvalidPairingUri("missing name".to_string()))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_identity_has_64_char_lowercase_hex_fingerprint() {
        let id = generate_self_signed_identity("Lenovo-Linux").unwrap();
        assert_eq!(id.fingerprint_hex.len(), 64);
        assert!(id
            .fingerprint_hex
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert!(!id.cert_der.is_empty());
        assert!(!id.key_der.is_empty());
    }

    #[test]
    fn derive_pairing_pin_matches_cross_platform_vector() {
        // 0x0001E240 = 123456
        let fp = format!("0001e240{}", "0".repeat(56));
        assert_eq!(derive_pairing_pin(&fp).unwrap(), "123456");
        assert!(verify_pairing_pin(&fp, "123456"));
        assert!(!verify_pairing_pin(&fp, "123457"));
        assert!(!verify_pairing_pin(&fp, "12345"));
    }

    #[test]
    fn pairing_qr_roundtrip() {
        let info = PairingInfo {
            host: "192.168.1.42".to_string(),
            port: 9443,
            fingerprint_hex: "ab".repeat(32),
            device_name: "Pixel 8 Pro".to_string(),
        };
        let uri = format_pairing_qr(&info);
        assert!(uri.starts_with("lanxfer://pair?"));
        let parsed = parse_pairing_qr(&uri).unwrap();
        assert_eq!(parsed, info);
    }

    #[test]
    fn parse_pairing_qr_rejects_invalid_uri() {
        assert!(parse_pairing_qr("https://example.com").is_err());
        assert!(parse_pairing_qr("lanxfer://pair?host=1.2.3.4&port=99999&fp=00&name=a").is_err());
    }
}
