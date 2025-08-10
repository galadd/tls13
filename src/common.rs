use std::sync::Arc;

pub struct Config {
    pub certificates: Vec<Certificate>,
    pub get_certificate:
        Option<Box<dyn Fn(&ClientHelloInfo) -> Result<Certificate, anyhow::Error> + Send + Sync>>,
    pub get_config_for_client:
        Option<Arc<dyn Fn(&ClientHelloInfo) -> Result<Arc<Config>, anyhow::Error> + Send + Sync>>,
    pub server_name: String,
}

pub struct Certificate {}

pub struct ClientHelloInfo {}

pub(crate) fn default_config() -> Arc<Config> {
    Arc::new(Config {
        certificates: Vec::new(),
        get_certificate: None,
        get_config_for_client: None,
        server_name: String::new(),
    })
}
