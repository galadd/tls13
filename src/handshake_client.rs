use crate::{conn::Conn, errors::TLSError};

impl Conn {
    pub(crate) fn client_handshake(&mut self) -> Result<(), TLSError> {
        todo!("client handshake")
    }
}
