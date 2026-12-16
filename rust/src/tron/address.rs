use super::Address;
use anychain_tron::TronAddress;

/// Remove the TRON network prefix for use in a Call.
pub fn parse_address(text: &str) -> Result<Address, &'static str> {
    if text.len() == 34 && text.starts_with('T') {
        let address = text
            .parse::<TronAddress>()
            .map_err(|_| "invalid TRON address or checksum")?;
        let raw = address.as_bytes();
        if raw[0] != 0x41 {
            return Err("expected TRON prefix 41");
        }
        return raw[1..]
            .try_into()
            .map_err(|_| "invalid TRON address length");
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
