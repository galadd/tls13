use crate::common::Config;
use crate::conn::Conn;
use std::sync::Arc;
// use crate::handshake_client;
use anyhow::{bail, Result};
use std::net::{TcpListener, TcpStream};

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

    pub fn accept(&mut self) -> Result<Conn, anyhow::Error> {
        let (stream, _) = self.listener.accept()?;
        Ok(server(stream, Arc::clone(&self.config)))
    }
}

pub fn listen(addr: &str, config: Arc<Config>) -> Result<Listener> {
    todo!("create a tls listener accepting connections")
}
