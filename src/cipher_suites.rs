use anyhow::bail;
use cpufeatures;
use digest::DynDigest;
use sha2::{Digest, Sha256, Sha384};
use std::sync::OnceLock;

trait Aead {
    fn encrypt(&mut self, nonce: &[u8], plaintext: &[u8], additional_data: &[u8]) -> Vec<u8>;
    fn decrypt(
        &mut self,
        nonce: &[u8],
        ciphertext: &[u8],
        additional_data: &[u8],
    ) -> Result<Vec<u8>, ()>;
}

pub(crate) struct CipherSuite {
    pub(crate) id: u16,
    pub(crate) key_len: usize,
    pub(crate) aead: fn(&[u8], &[u8]) -> Box<dyn Aead>,
    pub(crate) hash: Hash,
}

pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

pub const DEFAULT_CIPHER_SUITES: &[u16] = &[
    TLS_AES_128_GCM_SHA256,
    TLS_AES_256_GCM_SHA384,
    TLS_CHACHA20_POLY1305_SHA256,
];

pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn new(&self) -> Box<dyn DynDigest> {
        match self {
            Hash::Sha256 => Box::new(Sha256::new()),
            Hash::Sha384 => Box::new(Sha384::new()),
            Hash::Sha512 => Box::new(sha2::Sha512::new()),
        }
    }
}

fn get_cipher_suites() -> Vec<CipherSuite> {
    vec![
        CipherSuite {
            id: TLS_AES_128_GCM_SHA256,
            key_len: 16,
            aead: aead_aes_gcm_tls13,
            hash: Hash::Sha256,
        },
        CipherSuite {
            id: TLS_CHACHA20_POLY1305_SHA256,
            key_len: 32,
            aead: aead_chacha20_poly1305,
            hash: Hash::Sha256,
        },
        CipherSuite {
            id: TLS_AES_256_GCM_SHA384,
            key_len: 32,
            aead: aead_aes_gcm_tls13,
            hash: Hash::Sha384,
        },
    ]
}

fn aead_aes_gcm_tls13(key: &[u8], fixed_nonce: &[u8]) -> Box<dyn Aead> {
    todo!("aes-gcm aead FOR tls 1.3")
}

fn aead_chacha20_poly1305(key: &[u8], fixed_nonce: &[u8]) -> Box<dyn Aead> {
    todo!("chacha20-poly1305 aead")
}

pub(crate) fn mutual_cipher_suite(have: &[u16], want: u16) -> Result<CipherSuite, anyhow::Error> {
    let id: u16 = have
        .iter()
        .copied()
        .find(|&suite| suite == want)
        .ok_or_else(|| anyhow::anyhow!("cipher suite not found"))?;

    cipher_suite_by_id(id)
}

fn cipher_suite_by_id(id: u16) -> Result<CipherSuite, anyhow::Error> {
    for cipher_suite in get_cipher_suites() {
        if cipher_suite.id == id {
            return Ok(cipher_suite);
        }
    }
    bail!("cipher suite probably not supported")
}

static HAS_AES_GCM_HARDWARE_SUPPORT: OnceLock<bool> = OnceLock::new();

pub(crate) fn has_aes_gcm_hs() -> bool {
    *HAS_AES_GCM_HARDWARE_SUPPORT.get_or_init(|| {
        cpufeatures::new!(aes_flag, "aes");
        aes_flag::get()
    })
}
