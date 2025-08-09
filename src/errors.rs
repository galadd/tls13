use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub struct TLSError {}

impl fmt::Display for TLSError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS Error occured")
    }
}

impl std::error::Error for TLSError {}
