use crate::common::{default_config, Config};
use crate::conn::Conn;
use anyhow::{bail, Result};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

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
