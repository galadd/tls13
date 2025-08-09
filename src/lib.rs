pub mod common;
pub mod conn;
pub mod errors;
pub mod handshake_client;
pub mod handshake_messages;
pub mod handshake_server;
pub mod tls;

pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}
