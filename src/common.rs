use std::sync::Arc;

pub struct Config {
    pub(crate) certificates: Vec<Certificate>,
    pub(crate) get_certificate:
        Option<Box<dyn Fn(&ClientHelloInfo) -> Result<Certificate, anyhow::Error> + Send + Sync>>,
    pub(crate) get_config_for_client:
        Option<Arc<dyn Fn(&ClientHelloInfo) -> Result<Arc<Config>, anyhow::Error> + Send + Sync>>,
    pub(crate) server_name: String,
    pub(crate) curve_preferences: Vec<CurveId>,
}

const CURVE_P256: CurveId = 23;
const CURVE_P384: CurveId = 24;
const CURVE_P521: CurveId = 25;
const X25519: CurveId = 29;
const DEFAULT_CURVES: [CurveId; 4] = [CURVE_P256, CURVE_P384, CURVE_P521, X25519];

impl Config {
    pub(crate) fn curve_preferences(&self) -> &[CurveId] {
        if self.curve_preferences.is_empty() {
            &DEFAULT_CURVES
        } else {
            &self.curve_preferences
        }
    }
}

impl Default for Certificate {
    fn default() -> Self {
        Certificate {
            certificate: Vec::new(),
            private_key: None,
        }
    }
}

pub struct Certificate {
    pub certificate: Vec<Vec<u8>>,
    pub private_key: Option<PrivateKey>,
}

pub enum PrivateKey {
    Rsa(rsa::RsaPrivateKey),
    EcP256(p256::SecretKey),
    EcP384(p384::SecretKey),
}

pub struct ClientHelloInfo {}

pub(crate) fn default_config() -> Arc<Config> {
    Arc::new(Config {
        certificates: Vec::new(),
        get_certificate: None,
        get_config_for_client: None,
        server_name: String::new(),
        curve_preferences: Vec::new(),
    })
}

pub type SignatureScheme = u16;

pub type CurveId = u16;

pub struct PSKIdentity {
    label: Vec<u8>,
    obfuscated_ticket_age: u32,
}

pub(crate) struct KeyShare {
    pub(crate) group: CurveId,
    pub(crate) data: Vec<u8>,
}

impl Default for KeyShare {
    fn default() -> Self {
        Self {
            group: 0,
            data: Vec::new(),
        }
    }
}
