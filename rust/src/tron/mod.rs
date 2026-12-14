//! Offline TRON examples for a single owner using the default permission.
pub use crate::shared::{Address, Call, Method, owner};
use prost::encoding::{bytes, int64};
use secp256k1::SecretKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
fn tron(a: Address) -> Vec<u8> {
    [&[0x41][..], &a].concat()
}
#[derive(Clone)]
pub struct Transaction {
    pub json: Value,
    pub bytes: Vec<u8>,
    pub hash: [u8; 32],
    raw: Vec<u8>,
    owner: Address,
}

impl Transaction {
    pub fn build(owner: Address, call: Call) -> Result<Self, &'static str> {
        if call.amount <= 0 {
            return Err("expected positive base units");
        }
        let sender = tron(owner);
        let mut payload = Vec::new();
        bytes::encode(1, &sender, &mut payload);
        let (name, id, value) = if let Some(data) = call.calldata() {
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

        // Fixed reference block and milliseconds keep the examples reproducible.
        const NOW: i64 = 1_700_000_000_000;
        const FEE: i64 = 100_000_000;
        let reference = vec![0x12, 0x34];
        let block = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let mut desc = json!({"timestamp":NOW,"expiration":NOW+60000,"ref_block_bytes":hex::encode(&reference),"ref_block_hash":hex::encode(&block),
 "contract":[{"type":name,"parameter":{"type_url":url,"value":value}}]});
        // Field numbers follow protocol.Transaction.raw in wire order.
        let mut raw = Vec::new();
        bytes::encode(1, &reference, &mut raw);
        bytes::encode(4, &block, &mut raw);
        int64::encode(8, &(NOW + 60000), &mut raw);
        bytes::encode(11, &contract, &mut raw);
        int64::encode(14, &NOW, &mut raw);
        if id == 31 {
            int64::encode(18, &FEE, &mut raw);
            desc["fee_limit"] = json!(FEE)
        }
        // Only raw_data is hashed. The outer message also carries signatures.
        let hash: [u8; 32] = Sha256::digest(&raw).into();
        let mut bytes = Vec::new();
        bytes::encode(1, &raw, &mut bytes);
        let json = json!({"visible":false,"txID":hex::encode(hash),"raw_data_hex":hex::encode(&raw),"raw_data":desc});
        Ok(Self {
            json,
            bytes,
            hash,
            owner,
            raw,
        })
    }

    pub fn verify(&self, sig: &[u8]) -> bool {
        Sha256::digest(&self.raw)[..] == self.hash
            && crate::shared::verify(self.owner, self.hash, sig, false)
    }
    pub fn with_signature(&self, sig: &[u8]) -> Result<Self, &'static str> {
        if !self.verify(sig) {
            return Err("invalid owner signature");
        }
        let mut signed = self.clone();
        signed.bytes.clear();
        bytes::encode(1, &self.raw, &mut signed.bytes);
        bytes::encode(2, &sig.to_vec(), &mut signed.bytes);
        signed.json["signature"] = json!([hex::encode(sig)]);
        Ok(signed)
    }

    pub fn sign(&self, key: &SecretKey) -> Result<Self, &'static str> {
        self.with_signature(&crate::shared::sign(key, self.hash))
    }
}
