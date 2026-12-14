use super::Address;
use sha2::{Digest, Sha256};

/// Remove the TRON network prefix for use in a Call.
pub fn parse_address(text: &str) -> Result<Address, &'static str> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if text.len() == 34 && text.starts_with('T') {
        // Decode into 21 address bytes followed by four checksum bytes.
        let mut raw = [0u8; 25];
        for ch in text.bytes() {
            let mut carry = ALPHABET
                .iter()
                .position(|&b| b == ch)
                .ok_or("invalid TRON Base58 character")? as u16;
            for byte in raw.iter_mut().rev() {
                carry += 58 * u16::from(*byte);
                *byte = carry as u8;
                carry >>= 8;
            }
            if carry != 0 {
                return Err("TRON address overflow");
            }
        }
        let checksum = Sha256::digest(Sha256::digest(&raw[..21]));
        if raw[0] != 0x41 || raw[21..] != checksum[..4] {
            return Err("invalid TRON prefix or checksum");
        }
        return Ok(raw[1..21].try_into().unwrap());
    }
    let text = text.strip_prefix("0x").unwrap_or(text);
    let text = if text.len() == 42 {
        text.strip_prefix("41").ok_or("expected TRON prefix 41")?
    } else {
        text
    };
    let mut addr = [0; 20];
    hex::decode_to_slice(text, &mut addr)
        .map_err(|_| "expected a T address, 41-prefixed TRON hex or 20-byte hex")?;
    Ok(addr)
}
