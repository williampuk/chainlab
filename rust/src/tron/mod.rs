//! Offline TRON examples for a single owner using the default permission.
mod address;
pub use crate::shared::{Address, Call, Method, owner};
pub use address::parse_address;
use prost::encoding::{bytes, int64};
use secp256k1::SecretKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
// Protobuf uses a TRON prefix. Token arguments stay 20 bytes.
fn tron(a: Address) -> Vec<u8> {
    [&[0x41][..], &a].concat()
}
/// The hash is the TRON transaction ID before and after signing.
#[derive(Clone)]
pub struct Transaction {
    pub json: Value,
    pub bytes: Vec<u8>,
    pub hash: [u8; 32],
    raw: Vec<u8>,
    owner: Address,
    unsigned_json: Value,
}

impl Transaction {
    /// Expired fixture for reproducible offline tests.
    pub fn build(owner: Address, call: Call) -> Result<Self, &'static str> {
        Self::encode(
            owner,
            call,
            &[0x12, 0x34],
            &[1, 2, 3, 4, 5, 6, 7, 8],
            1_700_000_000_000,
            1_700_000_060_000,
            100_000_000,
        )
    }

    /// Supply the decoded blockID from Shasta's getnowblock, Unix milliseconds
    /// and the contract energy fee cap in sun. The node determines the network.
    pub fn build_shasta(
        owner: Address,
        call: Call,
        block_id: [u8; 32],
        now: i64,
        fee: i64,
    ) -> Result<Self, &'static str> {
        Self::build_shasta_with_lifetime(owner, call, block_id, now, 60_000, fee)
    }

    /// Expiration is the Unix timestamp plus the lifetime, both in milliseconds.
    pub fn build_shasta_with_lifetime(
        owner: Address,
        call: Call,
        block_id: [u8; 32],
        now: i64,
        lifetime_ms: i64,
        fee: i64,
    ) -> Result<Self, &'static str> {
        let expiration = now
            .checked_add(lifetime_ms)
            .filter(|&end| end > now)
            .ok_or("expected a positive lifetime that fits in Unix milliseconds")?;
        if block_id == [0; 32] || now <= 0 || (!matches!(call.method, Method::Native) && fee <= 0) {
            return Err(
                "expected a recent block ID, Unix milliseconds and positive contract fee limit",
            );
        }
        // The first eight bytes encode height. Keep its low two bytes and
        // the next eight bytes of the block ID for replay protection.
        Self::encode(
            owner,
            call,
            &block_id[6..8],
            &block_id[8..16],
            now,
            expiration,
            fee,
        )
    }

    fn encode(
        owner: Address,
        call: Call,
        reference: &[u8],
        block: &[u8],
        now: i64,
        expiration: i64,
        fee: i64,
    ) -> Result<Self, &'static str> {
        if call.amount <= 0 {
            return Err("expected positive base units");
        }
        let sender = tron(owner);
        let mut payload = Vec::new();
        bytes::encode(1, &sender, &mut payload);
        let (name, id, value) = if let Some(data) = call.calldata() {
            // The token recipient lives inside data. The outer address is the contract.
            let token = tron(call.token);
            bytes::encode(2, &token, &mut payload);
            bytes::encode(4, &data, &mut payload);
            (
                "TriggerSmartContract",
                31,
                json!({"owner_address":hex::encode(sender),"contract_address":hex::encode(token),"data":hex::encode(data)}),
            )
        } else {
            let to = tron(call.to);
            bytes::encode(2, &to, &mut payload);
            int64::encode(3, &call.amount, &mut payload);
            (
                "TransferContract",
                1,
                json!({"owner_address":hex::encode(sender),"to_address":hex::encode(to),"amount":call.amount}),
            )
        };
        // Wrap the typed payload in google.protobuf.Any and Transaction.Contract.
        let url = format!("type.googleapis.com/protocol.{name}");
        let mut param = Vec::new();
        bytes::encode(1, &url.as_bytes().to_vec(), &mut param);
        bytes::encode(2, &payload, &mut param);
        let mut contract = Vec::new();
        int64::encode(1, &id, &mut contract);
        bytes::encode(2, &param, &mut contract);

        // Rebuild and sign again if time runs out.
        let reference = reference.to_vec();
        let block = block.to_vec();
        let mut desc = json!({
            "timestamp": now,
            "expiration": expiration,
            "ref_block_bytes": hex::encode(&reference),
            "ref_block_hash": hex::encode(&block),
            "contract": [{"type":name,"parameter":{"type_url":url,"value":value}}]
        });
        // Field numbers follow protocol.Transaction.raw in wire order.
        let mut raw = Vec::new();
        bytes::encode(1, &reference, &mut raw);
        bytes::encode(4, &block, &mut raw);
        int64::encode(8, &expiration, &mut raw);
        bytes::encode(11, &contract, &mut raw);
        int64::encode(14, &now, &mut raw);
        if id == 31 {
            int64::encode(18, &fee, &mut raw);
            desc["fee_limit"] = json!(fee)
        }
        // Only raw_data is hashed. The outer message also carries signatures.
        let hash: [u8; 32] = Sha256::digest(&raw).into();
        let mut bytes = Vec::new();
        bytes::encode(1, &raw, &mut bytes);
        let json = json!({"visible":false,"txID":hex::encode(hash),"raw_data_hex":hex::encode(&raw),"raw_data":desc});
        Ok(Self {
            unsigned_json: json.clone(),
            json,
            bytes,
            hash,
            owner,
            raw,
        })
    }

    /// Recover the signer from the signature and compare it with the original owner.
    pub fn verify(&self, sig: &[u8]) -> bool {
        Sha256::digest(&self.raw)[..] == self.hash
            && crate::shared::verify(self.owner, self.hash, sig, false)
    }
    /// Attach an external signature to a copy after checking it.
    pub fn with_signature(&self, sig: &[u8]) -> Result<Self, &'static str> {
        if !self.verify(sig) {
            return Err("invalid owner signature");
        }
        let mut signed = self.clone();
        signed.bytes.clear();
        bytes::encode(1, &self.raw, &mut signed.bytes);
        bytes::encode(2, &sig.to_vec(), &mut signed.bytes);
        // Rebuild from the original view so edits to public JSON cannot contradict the bytes.
        signed.json = self.unsigned_json.clone();
        signed.json["signature"] = json!([hex::encode(sig)]);
        Ok(signed)
    }

    /// Sign locally without sending anything to a node.
    pub fn sign(&self, key: &SecretKey) -> Result<Self, &'static str> {
        self.with_signature(&crate::shared::sign(key, self.hash))
    }
}
