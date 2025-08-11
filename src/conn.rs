use crate::common::Config;
use std::sync::{atomic::AtomicBool, Arc};
use tokio::net::TcpStream;

pub struct Conn {
    pub(crate) conn: TcpStream,
    pub(crate) config: Arc<Config>,
    pub(crate) is_client: bool,
    pub(crate) handshake_fn: fn(&mut Conn) -> Result<(), anyhow::Error>,
    pub(crate) buffering: bool,
    pub(crate) is_handshake_complete: AtomicBool,
    pub(crate) vers: u16, // using for legacy version implementation esp 1.2 (0x0303)
    pub(crate) cipher_suite: u16,
    pub(crate) server_name: String,
}

impl Conn {
    pub fn new(conn: TcpStream, config: Arc<Config>) -> Self {
        Self {
            conn,
            config,
            handshake_fn: Self::default_handshake,
            is_client: false,
            buffering: false,
            is_handshake_complete: AtomicBool::new(false),
            vers: 0x0304,
            cipher_suite: 0,
            server_name: String::new(),
        }
    }

    fn default_handshake(&mut self) -> Result<(), anyhow::Error> {
        Ok(())
    }

    pub fn handshake(&mut self) -> Result<(), anyhow::Error> {
        (self.handshake_fn)(self)
    }

    pub(crate) fn flush(&mut self) -> Result<isize, anyhow::Error> {
        todo!("flush")
    }
}
