use crate::cipher_suites::{mutual_cipher_suite, CipherSuite, DEFAULT_CIPHER_SUITES};
use crate::common::{Certificate, CurveId, KeyShare, SignatureScheme};
use crate::conn::Conn;
use crate::handshake_messages::{ClientHelloMsg, ServerHelloMsg};
use crate::key_schedule::{curve_for_curve_id, generate_ecdhe_key};
use anyhow::Ok;
use digest::DynDigest;
use std::sync::atomic::Ordering::SeqCst;

const MAX_CLIENT_PSK_IDENTITIES: usize = 5;

pub struct ServerHandshakeState<'a> {
    c: &'a mut Conn,
    client_hello: ClientHelloMsg,
    hello: ServerHelloMsg,
    sent_dummy_ccs: bool,
    using_psk: bool,
    early_data: bool,
    suite: CipherSuite,
    cert: Certificate,
    sig_alg: SignatureScheme,
    early_secret: Vec<u8>,
    shared_key: Vec<u8>,
    handshake_secret: Vec<u8>,
    master_secret: Vec<u8>,
    traffic_secret: Vec<u8>,
    transcript: Box<dyn DynDigest>,
    client_finished: Vec<u8>,
}

impl<'a> ServerHandshakeState<'a> {
    pub(crate) fn handshake(&mut self) -> Result<(), anyhow::Error> {
        self.process_client_hello()?;
        self.check_for_resumption()?;
        self.pick_certificate()?;

        self.c.buffering = true;

        self.send_server_parameters()?;
        self.send_server_caertificate()?;
        self.send_server_finished()?;

        self.c.flush()?;

        self.read_client_certificate()?;
        self.read_client_finished()?;

        self.c.is_handshake_complete.store(true, SeqCst);

        Ok(())
    }

    fn process_client_hello(&mut self) -> Result<(), anyhow::Error> {
        self.hello = ServerHelloMsg::default();
        self.hello.vers = 0x0303; // TLS 1.2 Version
        self.hello.supported_version = self.c.vers;
        self.hello.session_id = self.client_hello.session_id.clone();
        self.hello.compression_method = 0;

        for suite_id in DEFAULT_CIPHER_SUITES {
            self.suite = mutual_cipher_suite(&self.client_hello.cipher_suites, *suite_id)?;
        }

        self.c.cipher_suite = self.suite.id;
        self.hello.cipher_suite = self.suite.id;
        self.transcript = self.suite.hash.new();

        let mut selected_group: CurveId = 0;
        let mut client_key_share: Option<&KeyShare> = None;

        'group_selection: for &preferred_group in self.c.config.curve_preferences() {
            for ks in &self.client_hello.key_shares {
                if ks.group == preferred_group {
                    selected_group = ks.group;
                    client_key_share = Some(ks);
                    break 'group_selection;
                }
            }

            if selected_group != 0 {
                continue;
            }

            for &group in &self.client_hello.supported_curves {
                if group == preferred_group {
                    selected_group = group;
                    break;
                }
            }
        }

        if selected_group == 0 {
            anyhow::bail!("tls: no ECDHE curve supported by both client and server");
        }

        if client_key_share.is_none() {
            self.do_hello_retry_request(selected_group)?;
            client_key_share = self.client_hello.key_shares.get(0);
        }

        if curve_for_curve_id(selected_group).is_none() {
            anyhow::bail!("tls: CurvePreferences includes unsupported curve");
        }

        let key = generate_ecdhe_key(selected_group)?;
        self.hello.server_share = KeyShare {
            group: selected_group,
            data: key.public_key(),
        };

        let _client_ks =
            client_key_share.ok_or_else(|| anyhow::anyhow!("missing client key share"))?;

        Ok(())
    }

    fn check_for_resumption(&mut self) -> Result<(), anyhow::Error> {
        todo!("check for resumption")
    }

    fn pick_certificate(&mut self) -> Result<(), anyhow::Error> {
        todo!("pick certificate")
    }

    fn send_server_parameters(&mut self) -> Result<(), anyhow::Error> {
        todo!("send server parameters")
    }

    fn send_server_caertificate(&mut self) -> Result<(), anyhow::Error> {
        todo!("send server certificate")
    }

    fn send_server_finished(&mut self) -> Result<(), anyhow::Error> {
        todo!("send server finished")
    }

    fn read_client_certificate(&mut self) -> Result<(), anyhow::Error> {
        todo!("read client certificate")
    }

    fn read_client_finished(&mut self) -> Result<(), anyhow::Error> {
        todo!("read client finished")
    }

    fn do_hello_retry_request(&mut self, _selected_group: CurveId) -> Result<(), anyhow::Error> {
        todo!("hello retry request")
    }
}

impl Conn {
    pub fn server_handshake(&mut self) -> Result<(), anyhow::Error> {
        // let client_hello = self.read_client_hello();
        //
        // let mut hs = ServerHandshakeState {
        //     c: self,
        //     client_hello: client_hello,
        // };
        //
        // hs.handshake()
        todo!("server handshake")
    }

    pub fn read_client_hello(&mut self) -> ClientHelloMsg {
        todo!("reads a client hello message")
    }
}
