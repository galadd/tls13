use crate::common::Config;
use std::sync::Arc;
use tokio::net::TcpStream;

pub struct Conn {
    pub(crate) conn: TcpStream,
    pub(crate) config: Arc<Config>,
    pub(crate) is_client: bool,
    pub(crate) handshake_fn: fn(&mut Conn) -> Result<(), anyhow::Error>,
}

impl Conn {
    pub fn new(conn: TcpStream, config: Arc<Config>) -> Self {
        Self {
            conn,
            config,
            handshake_fn: Self::default_handshake,
            is_client: false,
        }
    }

    fn default_handshake(&mut self) -> Result<(), anyhow::Error> {
        Ok(())
    }

    pub fn handshake(&mut self) -> Result<(), anyhow::Error> {
        (self.handshake_fn)(self)
    }
}
