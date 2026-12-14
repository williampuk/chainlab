use secp256k1::{
    Message, PublicKey, Secp256k1, SecretKey,
    ecdsa::{RecoverableSignature, RecoveryId},
};
use sha3::{Digest, Keccak256};
pub type Address = [u8; 20];
pub fn owner(key: &PublicKey) -> Address {
    // Skip the uncompressed point marker, then take the last 20 hash bytes.
    Keccak256::digest(&key.serialize_uncompressed()[1..])[12..]
        .try_into()
        .unwrap()
}

#[derive(Clone, Copy)]
pub enum Method {
    Native,
    Transfer,
    Approve,
    TransferFrom(Address),
    // Custom contract example, outside the standard token interface.
    ApproveFrom(Address),
}
#[derive(Clone, Copy)]
pub struct Call {
    pub method: Method,
    pub token: Address,
    pub to: Address, // spender for approvals
    pub amount: i64, // positive base units
}

impl Call {
    pub(crate) fn calldata(self) -> Option<Vec<u8>> {
        let (name, from) = match self.method {
            Method::Native => return None,
            Method::Transfer => ("transfer(address,uint256)", None),
            Method::Approve => ("approve(address,uint256)", None),
            Method::TransferFrom(a) => ("transferFrom(address,address,uint256)", Some(a)),
            Method::ApproveFrom(a) => ("approveFrom(address,address,uint256)", Some(a)),
        };
        // Like Ethereum, use four Keccak selector bytes followed by left-padded words.
        let mut data = Keccak256::digest(name)[..4].to_vec();
        for address in from.into_iter().chain([self.to]) {
            data.extend([0; 12]);
            data.extend(address);
        }
        data.extend([0; 24]);
        data.extend(self.amount.to_be_bytes());
        Some(data)
    }
}

pub(crate) fn verify(expected: Address, hash: [u8; 32], sig: &[u8], low_s: bool) -> bool {
    if sig.len() != 65 || sig[64] > 1 {
        return false;
    }
    let id = RecoveryId::try_from(i32::from(sig[64])).unwrap();
    let Ok(signature) = RecoverableSignature::from_compact(&sig[..64], id) else {
        return false;
    };
    if low_s {
        let original = signature.to_standard();
        let mut normalized = original;
        normalized.normalize_s();
        if normalized != original {
            return false;
        }
    }
    // Recovery can succeed for an unrelated digest. The recovered address
    // must equal the account that authorized this particular transaction.
    Secp256k1::verification_only()
        .recover_ecdsa(Message::from_digest(hash), &signature)
        .is_ok_and(|key| owner(&key) == expected)
}

pub(crate) fn sign(key: &SecretKey, hash: [u8; 32]) -> Vec<u8> {
    let (id, rs) = Secp256k1::signing_only()
        .sign_ecdsa_recoverable(Message::from_digest(hash), key)
        .serialize_compact();
    let mut sig = rs.to_vec();
    sig.push(i32::from(id) as u8);
    sig
}
