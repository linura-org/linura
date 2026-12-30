//! Ephemeral authority for the private restart fixtures only. A complete
//! key is required before either fixture can open a transaction store.
use std::io::{self, Read};

fn read_key(source: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(32);
    if source.take(32).read_to_end(&mut bytes)? != 32 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes)
}

pub(super) fn fresh_key() -> Vec<u8> {
    std::fs::File::open("/dev/urandom")
        .and_then(read_key)
        .unwrap_or_else(|_| unreachable!("fixture entropy unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_restart_key_rejects_missing_or_partial_input() {
        for length in 0..32 {
            assert!(matches!(
                read_key(io::repeat(0).take(length)),
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof
            ));
        }
        let mut source = io::repeat(0).take(33);
        assert!(read_key(&mut source).is_ok_and(|bytes| bytes.len() == 32));
        assert_eq!(source.limit(), 1);
    }
}
