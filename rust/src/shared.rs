use alloy_primitives::U256;
use alloy_sol_types::{SolCall, sol};
use secp256k1::{
    Message, PublicKey, Secp256k1, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha3::{Digest, Keccak256};
/// Common 20-byte address without a network prefix.
pub type Address = [u8; 20];
/// Derive the signing account from its public key.
pub fn owner(key: &PublicKey) -> Address {
    // Skip the uncompressed point marker, then take the last 20 hash bytes.
    Keccak256::digest(&key.serialize_uncompressed()[1..])[12..]
        .try_into()
        .unwrap()
}

/// Accept raw SEC1 or DER SubjectPublicKeyInfo. These canonical headers
/// require id-ecPublicKey, named curve secp256k1 and zero unused bits.
pub fn parse_public_key(data: &[u8]) -> Result<PublicKey, &'static str> {
    const COMPRESSED: &[u8] = b"\x30\x36\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x22\x00";
    const UNCOMPRESSED: &[u8] = b"\x30\x56\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a\x03\x42\x00";
    let point = match data.len() {
        56 => data
            .strip_prefix(COMPRESSED)
            .ok_or("invalid compressed secp256k1 SPKI")?,
        88 => data
            .strip_prefix(UNCOMPRESSED)
            .ok_or("invalid uncompressed secp256k1 SPKI")?,
        _ => data,
    };
    if !matches!(
        (point.len(), point.first()),
        (33, Some(2 | 3)) | (65, Some(4))
    ) {
        return Err("expected a secp256k1 SEC1 public key or DER SubjectPublicKeyInfo");
    }
    PublicKey::from_slice(point).map_err(|_| "invalid secp256k1 point")
}

pub fn owner_from_public_key(data: &[u8]) -> Result<Address, &'static str> {
    Ok(owner(&parse_public_key(data)?))
}

pub fn load_public_key(input: &str) -> Result<PublicKey, Box<dyn std::error::Error>> {
    Ok(parse_public_key(&load_signer_bytes(input)?)?)
}

/// Read Base64 DER, hex or @path to a binary public key.
pub fn load_owner(input: &str) -> Result<Address, Box<dyn std::error::Error>> {
    Ok(owner(&load_public_key(input)?))
}

// Public keys and DER signatures share the same input encodings.
fn load_signer_bytes(input: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    };
    let input = input.trim();
    let data = if let Some(path) = input.strip_prefix('@') {
        std::fs::read(path)?
    } else if input.starts_with('M') {
        // A DER SEQUENCE starts with 0x30, which always encodes to an initial M.
        let encoded = input.split_whitespace().collect::<String>();
        let engine = if encoded.ends_with('=') {
            STANDARD
        } else {
            STANDARD_NO_PAD
        };
        engine.decode(encoded)?
    } else {
        hex::decode(input.strip_prefix("0x").unwrap_or(input))?
    };
    Ok(data)
}

#[derive(Clone, Copy)]
pub enum Method {
    Native,
    Transfer,
    /// Allow the spender to use tokens later. No tokens move yet.
    Approve,
    /// Spend from the enclosed address using its existing allowance.
    TransferFrom(Address),
    // Custom contract example, outside the standard token interface.
    ApproveFrom(Address),
}
#[derive(Clone, Copy)]
pub struct Call {
    pub method: Method,
    /// Contract address. Ignored for native ETH and TRX.
    pub token: Address,
    pub to: Address, // spender for approvals
    /// Base units. Token amounts may be zero.
    pub amount: U256,
}

sol! {
    function transfer(address to, uint256 amount);
    function approve(address spender, uint256 amount);
    function transferFrom(address from, address to, uint256 amount);
    function approveFrom(address from, address spender, uint256 amount);
}

impl Call {
    pub(crate) fn calldata(self) -> Option<Vec<u8>> {
        let to = self.to.into();
        let amount = self.amount;
        Some(match self.method {
            Method::Native => return None,
            Method::Transfer => transferCall { to, amount }.abi_encode(),
            Method::Approve => approveCall {
                spender: to,
                amount,
            }
            .abi_encode(),
            Method::TransferFrom(from) => transferFromCall {
                from: from.into(),
                to,
                amount,
            }
            .abi_encode(),
            Method::ApproveFrom(from) => approveFromCall {
                from: from.into(),
                spender: to,
                amount,
            }
            .abi_encode(),
        })
    }
}

/// Show exact matches against the example ABI. This cannot establish what a
/// deployed contract actually does.
pub(crate) fn token_arguments(data: &[u8]) -> Option<serde_json::Value> {
    use serde_json::json;
    fn decode<T: SolCall>(data: &[u8]) -> Option<T> {
        let call = T::abi_decode_validate(data).ok()?;
        (call.abi_encode() == data).then_some(call)
    }
    let selector: [u8; 4] = data.get(..4)?.try_into().ok()?;
    Some(match selector {
        transferCall::SELECTOR => {
            let c = decode::<transferCall>(data)?;
            json!({"method":"transfer", "recipient":hex::encode(c.to), "amount_base_units":c.amount.to_string()})
        }
        approveCall::SELECTOR => {
            let c = decode::<approveCall>(data)?;
            json!({"method":"approve", "spender":hex::encode(c.spender), "amount_base_units":c.amount.to_string()})
        }
        transferFromCall::SELECTOR => {
            let c = decode::<transferFromCall>(data)?;
            json!({"method":"transferFrom", "from":hex::encode(c.from), "recipient":hex::encode(c.to), "amount_base_units":c.amount.to_string()})
        }
        approveFromCall::SELECTOR => {
            let c = decode::<approveFromCall>(data)?;
            json!({"method":"approveFrom", "from":hex::encode(c.from), "spender":hex::encode(c.spender), "amount_base_units":c.amount.to_string()})
        }
        _ => return None,
    })
}

/// Supply either recoverable hex or a DER signature in Base64, hex or a binary
/// @path. Use the exact transaction digest sent to the signer.
pub fn load_signature(
    expected: Address,
    hash: [u8; 32],
    signature_hex: &str,
    signature_der: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(
        load_signature_for(hash, signature_hex, signature_der, |key| {
            owner(key) == expected
        })?
        .1,
    )
}

/// Match the recovered key against the chain's owner rule.
/// The returned signature is R || S || recovery ID.
pub fn load_signature_for(
    hash: [u8; 32],
    signature_hex: &str,
    signature_der: &str,
    matches: impl Fn(&PublicKey) -> bool,
) -> Result<(PublicKey, Vec<u8>), Box<dyn std::error::Error>> {
    if signature_hex.is_empty() == signature_der.is_empty() {
        return Err("supply exactly one of signature_hex and signature_der".into());
    }
    if !signature_hex.is_empty() {
        let sig = hex::decode(signature_hex)?;
        let key = recover_key(hash, &sig, false)
            .filter(&matches)
            .ok_or("invalid R || S || recovery ID for this owner and digest")?;
        return Ok((key, sig));
    }

    let data = load_signer_bytes(signature_der)?;
    let mut parsed =
        secp256k1::ecdsa::Signature::from_der(&data).map_err(|_| "invalid DER signature")?;
    // DER omits the recovery ID. Normalize before finding the matching parity.
    parsed.normalize_s();
    let mut sig = parsed.serialize_compact().to_vec();
    sig.push(0);
    for id in 0..=1 {
        sig[64] = id;
        if let Some(key) = recover_key(hash, &sig, true).filter(&matches) {
            return Ok((key, sig));
        }
    }
    Err("DER signature does not match this owner and digest".into())
}

pub(crate) fn verify(expected: Address, hash: [u8; 32], sig: &[u8], low_s: bool) -> bool {
    recover_key(hash, sig, low_s).is_some_and(|key| owner(&key) == expected)
}

fn recover_key(hash: [u8; 32], sig: &[u8], low_s: bool) -> Option<PublicKey> {
    if sig.len() != 65 || sig[64] > 1 {
        return None;
    }
    let id = RecoveryId::try_from(i32::from(sig[64])).unwrap();
    let Ok(signature) = RecoverableSignature::from_compact(&sig[..64], id) else {
        return None;
    };
    // Ethereum allows only the smaller of the two equivalent S values.
    if low_s {
        let original = signature.to_standard();
        let mut normalized = original;
        normalized.normalize_s();
        if normalized != original {
            return None;
        }
    }
    Secp256k1::verification_only()
        .recover_ecdsa(Message::from_digest(hash), &signature)
        .ok()
}

/// Sign a precomputed digest and return R, S and the recovery bit.
pub fn sign(key: &SecretKey, hash: [u8; 32]) -> Vec<u8> {
    let (id, rs) = Secp256k1::signing_only()
        .sign_ecdsa_recoverable(Message::from_digest(hash), key)
        .serialize_compact();
    let mut sig = rs.to_vec();
    sig.push(i32::from(id) as u8);
    sig
}
