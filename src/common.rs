use std::sync::Arc;

pub struct Config {
    pub certificates: Vec<Certificate>,
    pub get_certificate:
        Option<Box<dyn Fn(&ClientHelloInfo) -> Result<Certificate, anyhow::Error> + Send + Sync>>,
    pub get_config_for_client:
        Option<Arc<dyn Fn(&ClientHelloInfo) -> Result<Arc<Config>, anyhow::Error> + Send + Sync>>,
}

pub struct Certificate {}

pub struct ClientHelloInfo {}
