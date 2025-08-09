use crate::conn::Conn;
use crate::errors::TLSError;
use crate::handshake_messages::ClientHelloMsg;

pub struct ServerHandshakeState<'a> {
    c: &'a mut Conn,
    client_hello: ClientHelloMsg,
}

impl<'a> ServerHandshakeState<'a> {
    pub(crate) fn handshake(&mut self) -> Result<(), TLSError> {
        todo!("handshake")
    }
}

impl Conn {
    pub fn server_handshake(&mut self) -> Result<(), TLSError> {
        let client_hello = self.read_client_hello();

        let mut hs = ServerHandshakeState {
            c: self,
            client_hello: client_hello,
        };

        hs.handshake()
    }

    pub fn read_client_hello(&mut self) -> ClientHelloMsg {
        todo!("reads a client hello message")
    }
}
