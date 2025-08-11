use crate::common::{CurveId, KeyShare, PSKIdentity, SignatureScheme};

pub struct ClientHelloMsg {
    pub raw: Vec<u8>,
    pub vers: u16,
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub server_name: String,
    pub ocsp_stapling: bool,
    pub supported_curves: Vec<CurveId>,
    pub supported_points: Vec<u8>,
    pub ticket_supported: bool,
    pub session_ticket: Vec<u8>,
    pub supported_signature_algorithms: Vec<SignatureScheme>,
    pub supported_signature_algorithms_cert: Vec<SignatureScheme>,
    pub secure_renegotiation_supported: bool,
    pub secure_renegotiation: Vec<u8>,
    pub extended_master_secret: bool,
    pub alpn_protocols: Vec<String>,
    pub scts: bool,
    pub supported_versions: Vec<u16>,
    pub cookie: Vec<u8>,
    pub key_shares: Vec<KeyShare>,
    pub early_data: bool,
    pub psk_modes: Vec<u8>,
    pub psk_identities: Vec<PSKIdentity>,
    pub psk_binders: Vec<Vec<u8>>,
    pub quic_transport_parameters: Vec<u8>,
}

pub struct ServerHelloMsg {
    pub(crate) raw: Vec<u8>,
    pub(crate) vers: u16,
    pub(crate) random: Vec<u8>,
    pub(crate) session_id: Vec<u8>,
    pub(crate) cipher_suite: u16,
    pub(crate) compression_method: u8,
    pub(crate) ocsp_stapling: bool,
    pub(crate) ticket_supported: bool,
    pub(crate) secure_renegotiation_supported: bool,
    pub(crate) secure_renegotiation: Vec<u8>,
    pub(crate) extended_master_secret: bool,
    pub(crate) alpn_protocol: String,
    pub(crate) scts: Vec<Vec<u8>>,
    pub(crate) supported_version: u16,
    pub(crate) server_share: KeyShare,
    pub(crate) selected_identity_present: bool,
    pub(crate) selected_identity: u16,
    pub(crate) supported_points: Vec<u8>,

    // HelloRetryRequest extensions
    pub(crate) cookie: Vec<u8>,
    pub(crate) selected_group: CurveId,
}

impl Default for ServerHelloMsg {
    fn default() -> Self {
        Self {
            raw: Vec::new(),
            vers: 0x0304, // TLS1.3
            random: Vec::new(),
            session_id: Vec::new(),
            cipher_suite: 0,
            compression_method: 0,
            ocsp_stapling: false,
            ticket_supported: false,
            secure_renegotiation_supported: false,
            secure_renegotiation: Vec::new(),
            extended_master_secret: false,
            alpn_protocol: String::new(),
            scts: Vec::new(),
            supported_version: 0,
            server_share: KeyShare::default(),
            selected_identity_present: false,
            selected_identity: 0,
            supported_points: Vec::new(),
            cookie: Vec::new(),
            selected_group: CurveId::default(),
        }
    }
}
