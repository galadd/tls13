use crate::common::{default_config, Certificate, Config, PrivateKey};
use crate::conn::Conn;
use ::pem::parse_many;
use anyhow::{anyhow, bail, Result};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey as _;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use std::path::Path;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use x509_parser::{
    certificate::X509Certificate, nom::AsBytes, parse_x509_certificate, public_key::PublicKey,
};

pub fn server(conn: TcpStream, config: Arc<Config>) -> Conn {
    let mut c = Conn::new(conn, config);
    c.handshake_fn = Conn::server_handshake;
    c
}

pub fn client(conn: TcpStream, config: Arc<Config>) -> Conn {
    let mut c = Conn::new(conn, config);
    c.is_client = true;
    c.handshake_fn = Conn::client_handshake;
    c
}

pub struct Listener {
    listener: TcpListener,
    config: Arc<Config>,
}

impl Listener {
    pub fn new_listener(inner: TcpListener, config: Arc<Config>) -> Self {
        Listener {
            listener: inner,
            config: config,
        }
    }

    pub async fn accept(&mut self) -> Result<Conn, anyhow::Error> {
        let (stream, _) = self.listener.accept().await?;
        Ok(server(stream, Arc::clone(&self.config)))
    }
}

pub async fn listen(addr: &str, config: Arc<Config>) -> Result<Listener> {
    if config.certificates.is_empty()
        && config.get_certificate.is_none()
        && config.get_config_for_client.is_none()
    {
        bail!("tls: config not set");
    }

    let tcp_listener = TcpListener::bind(addr).await?;
    Ok(Listener::new_listener(tcp_listener, config))
}

pub async fn dial(
    addr: &str,
    config: Option<Arc<Config>>,
    timeout_dur: Option<Duration>,
    deadline: Option<Instant>,
) -> Result<Conn, anyhow::Error> {
    let connect_future = async {
        let stream = TcpStream::connect(addr).await?;
        Result::<TcpStream>::Ok(stream)
    };

    let raw_stream = if let Some(dur) = timeout_dur {
        timeout(dur, connect_future).await??
    } else if let Some(deadline) = deadline {
        let dur = deadline.saturating_duration_since(Instant::now());
        timeout(dur, connect_future).await??
    } else {
        connect_future.await?
    };

    let hostname = addr
        .rsplit_once(':')
        .map(|(host, _)| host.to_string())
        .unwrap_or_else(|| addr.to_string());

    let config = match config {
        Some(mut c) => {
            if Arc::get_mut(&mut c)
                .map(|cfg| cfg.server_name.is_empty())
                .unwrap_or(false)
            {
                if let Some(cfg) = Arc::get_mut(&mut c) {
                    cfg.server_name = hostname;
                }
            }
            c
        }
        None => {
            let mut c = default_config();
            if Arc::get_mut(&mut c).is_some() {
                Arc::get_mut(&mut c).unwrap().server_name = hostname;
            }
            c
        }
    };

    let mut conn = client(raw_stream, config);
    conn.handshake()?;

    Ok(conn)
}

pub async fn load_x509_keypair<P: AsRef<Path>>(
    cert_file: P,
    key_file: P,
) -> Result<Certificate, anyhow::Error> {
    let cert_pem = tokio::fs::read(cert_file).await?;
    let key_pem = tokio::fs::read(key_file).await?;
    x509_keypair(&cert_pem, &key_pem)
}

pub fn x509_keypair(cert_perm: &[u8], key_pem: &[u8]) -> Result<Certificate, anyhow::Error> {
    let mut cert = Certificate::default();
    let mut skipped_blocks = vec![];

    for block in &parse_many(cert_perm)? {
        if block.tag() == "CERTIFICATE" {
            cert.certificate.push(block.contents().to_vec());
        } else {
            skipped_blocks.push(block.tag().to_string());
        }
    }

    if cert.certificate.is_empty() {
        if skipped_blocks.is_empty() {
            bail!("tls: no pem data found in certificate input")
        }
        if skipped_blocks.len() == 1 && skipped_blocks[0].ends_with("PRIVATE KEY") {
            bail!("tls: found private key, but no certificate")
        }
        bail!(
            "tls: failed to find CERTIFICATE pem block, skipped: {:?}",
            skipped_blocks
        )
    }

    let mut key_block = None;
    skipped_blocks.clear();

    let key_pems = parse_many(key_pem)?;
    for block in &key_pems {
        if block.tag() == "PRIVATE KEY" || block.tag().to_string().ends_with(" PRIVATE KEY") {
            key_block = Some(block.contents());
        } else {
            skipped_blocks.push(block.tag().to_string());
        }
    }

    let key_block = match key_block {
        Some(block) => block,
        None => {
            if skipped_blocks.is_empty() {
                bail!("tls: no PEM data found in key input")
            } else if skipped_blocks.len() == 1 && skipped_blocks[0] == "CERTIFICATE" {
                bail!("tls: found certificate in key input")
            } else {
                bail!(
                    "tls: no PRIVATE KEY PEM block found, skipped: {:?}",
                    skipped_blocks
                )
            }
        }
    };

    // parse public key from first certificate
    let (_, x509_cert) =
        parse_x509_certificate(&cert.certificate[0]).map_err(|e| anyhow!("x509 parse: {}", e))?;

    verify_keypair_match(&x509_cert, cert.private_key.as_ref().unwrap())?;

    cert.private_key = Some(parse_private_key(key_block)?);

    Ok(cert)
}

fn verify_keypair_match(
    x509_cert: &X509Certificate,
    private_key: &PrivateKey,
) -> Result<(), anyhow::Error> {
    match (&x509_cert.public_key().parsed(), private_key) {
        (Ok(PublicKey::RSA(pub_key)), PrivateKey::Rsa(priv_key)) => {
            let pub_n = pub_key.modulus.as_bytes();
            let priv_n = priv_key.n().to_bytes_be();
            if pub_n != priv_n {
                bail!("tls: private key does not match public key")
            }
        }

        (Ok(PublicKey::EC(pub_key)), PrivateKey::EcP256(priv_key)) => {
            let derived_public = priv_key.public_key();
            let derived_point = derived_public.to_encoded_point(false);

            let cert_pub_key = pub_key.data();
            if derived_point.as_bytes() != cert_pub_key {
                bail!("tls: private key does not match public key")
            }
        }

        (Ok(PublicKey::EC(pub_key)), PrivateKey::EcP384(priv_key)) => {
            let derived_public = priv_key.public_key();
            let derived_point = derived_public.to_encoded_point(false);

            let cert_pub_key = pub_key.data();
            if derived_point.as_bytes() != cert_pub_key {
                bail!("tls: private key does not match public key")
            }
        }

        _ => bail!("unknown public key algorithm"),
    }

    Ok(())
}

fn parse_private_key(der: &[u8]) -> Result<PrivateKey, anyhow::Error> {
    if let Ok(key) = rsa::RsaPrivateKey::from_pkcs1_der(der) {
        return Ok(PrivateKey::Rsa(key));
    }
    if let Ok(key) = rsa::RsaPrivateKey::from_pkcs8_der(der) {
        return Ok(PrivateKey::Rsa(key));
    }
    if let Ok(key) = p256::SecretKey::from_pkcs8_der(der) {
        return Ok(PrivateKey::EcP256(key));
    }
    if let Ok(key) = p384::SecretKey::from_pkcs8_der(der) {
        return Ok(PrivateKey::EcP384(key));
    }

    bail!("tls: failed to parse private key")
}
