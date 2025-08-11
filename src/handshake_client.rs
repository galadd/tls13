use crate::conn::Conn;

impl Conn {
    pub(crate) fn client_handshake(&mut self) -> Result<(), anyhow::Error> {
        todo!("client handshake")
    }
}
