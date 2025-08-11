use crate::common::CurveId;
use rand_core::OsRng;

// Curve ID constants (from TLS specs 4.2.7)
const X25519: u16 = 0x001d;
const CURVE_P256: u16 = 0x0017;
const CURVE_P384: u16 = 0x0018;
const CURVE_P521: u16 = 0x0019;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Curve {
    X25519,
    P256,
    P384,
    P521,
}

impl Curve {
    fn x25519() -> Self {
        Curve::X25519
    }

    fn p256() -> Self {
        Curve::P256
    }

    fn p384() -> Self {
        Curve::P384
    }

    fn p521() -> Self {
        Curve::P521
    }

    fn generate_key(&self) -> Result<Box<dyn EcdhPrivateKey>, anyhow::Error> {
        match self {
            Curve::X25519 => {
                let secret = x25519_dalek::StaticSecret::random_from_rng(OsRng);
                Ok(Box::new(X25519PrivateKey { secret }))
            }
            Curve::P256 => {
                let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
                Ok(Box::new(P256PrivateKey { secret }))
            }
            Curve::P384 => {
                let secret = p384::ecdh::EphemeralSecret::random(&mut OsRng);
                Ok(Box::new(P384PrivateKey { secret }))
            }
            Curve::P521 => {
                let secret = p521::ecdh::EphemeralSecret::random(&mut OsRng);
                Ok(Box::new(P521PrivateKey { secret }))
            }
        }
    }
}

pub(crate) trait EcdhPrivateKey: Send + Sync {
    fn public_key(&self) -> Vec<u8>;
    fn shared_secret(&self, peer_public: &[u8]) -> Result<Vec<u8>, anyhow::Error>;
}

struct X25519PrivateKey {
    secret: x25519_dalek::StaticSecret,
}

impl EcdhPrivateKey for X25519PrivateKey {
    fn public_key(&self) -> Vec<u8> {
        x25519_dalek::PublicKey::from(&self.secret)
            .as_bytes()
            .to_vec()
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        if peer_public.len() != 32 {
            return Err(anyhow::anyhow!("Invalid X25519 public key length"));
        }
        let mut peer_key_bytes = [0u8; 32];
        peer_key_bytes.copy_from_slice(peer_public);
        let peer_key = x25519_dalek::PublicKey::from(peer_key_bytes);
        let shared = self.secret.diffie_hellman(&peer_key);
        Ok(shared.as_bytes().to_vec())
    }
}

struct P256PrivateKey {
    secret: p256::ecdh::EphemeralSecret,
}

impl EcdhPrivateKey for P256PrivateKey {
    fn public_key(&self) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let public_key = self.secret.public_key();
        public_key.to_encoded_point(false).as_bytes().to_vec()
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        use p256::elliptic_curve::sec1::FromEncodedPoint;

        let peer_point = p256::EncodedPoint::from_bytes(peer_public)
            .map_err(|e| anyhow::anyhow!("Invalid P256 public key: {}", e))?;
        let peer_key = p256::PublicKey::from_encoded_point(&peer_point)
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("Invalid P256 public key point"))?;

        let shared = self.secret.diffie_hellman(&peer_key);
        Ok(shared.raw_secret_bytes().to_vec())
    }
}

struct P384PrivateKey {
    secret: p384::ecdh::EphemeralSecret,
}

impl EcdhPrivateKey for P384PrivateKey {
    fn public_key(&self) -> Vec<u8> {
        use p384::elliptic_curve::sec1::ToEncodedPoint;
        let public_key = self.secret.public_key();
        public_key.to_encoded_point(false).as_bytes().to_vec()
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        use p384::elliptic_curve::sec1::FromEncodedPoint;

        let peer_point = p384::EncodedPoint::from_bytes(peer_public)
            .map_err(|e| anyhow::anyhow!("Invalid P384 public key: {}", e))?;
        let peer_key = p384::PublicKey::from_encoded_point(&peer_point)
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("Invalid P384 public key point"))?;

        let shared = self.secret.diffie_hellman(&peer_key);
        Ok(shared.raw_secret_bytes().to_vec())
    }
}

struct P521PrivateKey {
    secret: p521::ecdh::EphemeralSecret,
}

impl EcdhPrivateKey for P521PrivateKey {
    fn public_key(&self) -> Vec<u8> {
        use p521::elliptic_curve::sec1::ToEncodedPoint;
        let public_key = self.secret.public_key();
        public_key.to_encoded_point(false).as_bytes().to_vec()
    }

    fn shared_secret(&self, peer_public: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        use p521::elliptic_curve::sec1::FromEncodedPoint;

        let peer_point = p521::EncodedPoint::from_bytes(peer_public)
            .map_err(|e| anyhow::anyhow!("Invalid P521 public key: {}", e))?;
        let peer_key = p521::PublicKey::from_encoded_point(&peer_point)
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("Invalid P521 public key point"))?;

        let shared = self.secret.diffie_hellman(&peer_key);
        Ok(shared.raw_secret_bytes().to_vec())
    }
}

// 4.2.8
pub(crate) fn generate_ecdhe_key(curve_id: u16) -> Result<Box<dyn EcdhPrivateKey>, anyhow::Error> {
    let curve = curve_for_curve_id(curve_id)
        .ok_or_else(|| anyhow::anyhow!("tls: internal error: unsupported curve"))?;

    curve.generate_key()
}

pub(crate) fn curve_for_curve_id(id: CurveId) -> Option<Curve> {
    match id {
        X25519 => Some(Curve::x25519()),
        CURVE_P256 => Some(Curve::p256()),
        CURVE_P384 => Some(Curve::p384()),
        CURVE_P521 => Some(Curve::p521()),
        _ => None,
    }
}
