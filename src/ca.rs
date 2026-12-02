//! Certificate authority: a root CA generated on first run and persisted to
//! disk, plus on-the-fly leaf certificates for every intercepted host.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use base64::Engine;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::{
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use time::{Duration, OffsetDateTime};

const CA_COMMON_NAME: &str = "Strobes Proxy CA";
const CA_ORG: &str = "Strobes Proxy";

pub struct CertAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    leaf_key: KeyPair,
    leaf_key_der: Vec<u8>,
    /// The CA certificate as written to disk — this is what users must trust.
    pub ca_pem: String,
    pub ca_path: PathBuf,
    cache: Mutex<HashMap<(String, bool), Arc<ServerConfig>>>,
    serial: AtomicU64,
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_COMMON_NAME);
    dn.push(DnType::OrganizationName, CA_ORG);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);
    params
}

impl CertAuthority {
    /// Load the CA from `dir`, generating and persisting a new one if absent.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");

        let (ca_key, ca_cert, ca_pem) = if cert_path.exists() && key_path.exists() {
            let key_pem = fs::read_to_string(&key_path)?;
            let ca_pem = fs::read_to_string(&cert_path)?;
            let key = KeyPair::from_pem(&key_pem).context("parsing ca.key")?;
            // Rebuild an in-memory issuer with the same subject and key. Leaf
            // certificates chain to the on-disk certificate because the
            // issuer name and public key are identical.
            let cert = ca_params().self_signed(&key)?;
            (key, cert, ca_pem)
        } else {
            let key = KeyPair::generate()?;
            let cert = ca_params().self_signed(&key)?;
            let ca_pem = cert.pem();
            fs::write(&cert_path, &ca_pem)?;
            fs::write(&key_path, key.serialize_pem())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
            }
            (key, cert, ca_pem)
        };

        // One key is shared by every leaf certificate. It is persisted so its
        // SPKI hash (which the launched browser is told to trust) is stable.
        let leaf_path = dir.join("leaf.key");
        let leaf_key = match fs::read_to_string(&leaf_path).ok().and_then(|p| KeyPair::from_pem(&p).ok()) {
            Some(k) => k,
            None => {
                let k = KeyPair::generate()?;
                fs::write(&leaf_path, k.serialize_pem())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&leaf_path, fs::Permissions::from_mode(0o600))?;
                }
                k
            }
        };
        let leaf_key_der = leaf_key.serialize_der();
        Ok(Self {
            ca_cert,
            ca_key,
            leaf_key,
            leaf_key_der,
            ca_pem,
            ca_path: cert_path,
            cache: Mutex::new(HashMap::new()),
            serial: AtomicU64::new(1),
        })
    }

    /// DER encoding of the CA certificate (for `.cer` downloads).
    pub fn ca_der(&self) -> Vec<u8> {
        let b64: String = self
            .ca_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .unwrap_or_default()
    }

    /// Base64 SHA-256 of the leaf certificates' SubjectPublicKeyInfo, as used
    /// by Chromium's `--ignore-certificate-errors-spki-list`.
    pub fn leaf_spki_sha256(&self) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, &self.leaf_key.public_key_der());
        base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
    }

    fn next_serial(&self) -> SerialNumber {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let n = self.serial.fetch_add(1, Ordering::Relaxed);
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(&nanos.to_be_bytes());
        bytes.extend_from_slice(&n.to_be_bytes());
        bytes[0] = (bytes[0] & 0x7f) | 0x40; // positive, non-zero leading byte
        SerialNumber::from_slice(&bytes)
    }

    /// TLS server config presenting a certificate for `host`, signed by our CA.
    /// `h2`: also offer HTTP/2 to the client via ALPN.
    pub fn server_config(&self, host: &str, h2: bool) -> Result<Arc<ServerConfig>> {
        let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        if let Some(cfg) = self.cache.lock().unwrap().get(&(host.clone(), h2)) {
            return Ok(cfg.clone());
        }

        let mut params = CertificateParams::new(vec![host.clone()])
            .with_context(|| format!("invalid host name {host:?}"))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.as_str());
        params.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(365);
        params.serial_number = Some(self.next_serial());
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let cert = params.signed_by(&self.leaf_key, &self.ca_cert, &self.ca_key)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone()));
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
        cfg.alpn_protocols = if h2 { vec![b"h2".to_vec(), b"http/1.1".to_vec()] } else { vec![b"http/1.1".to_vec()] };
        let cfg = Arc::new(cfg);
        self.cache.lock().unwrap().insert((host, h2), cfg.clone());
        Ok(cfg)
    }
}
