//! Offline TRON examples for a single owner using the default permission.
mod address;
mod decode;
pub use crate::shared::{Address, Call, Method, owner};
pub use address::parse_address;
use anychain_tron::{
    TronTransactionParameters,
    protocol::Tron::{Transaction as TronTransaction, transaction::Raw},
    trx,
};
use protobuf::{EnumFull, Message};
use secp256k1::SecretKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
// Protobuf uses a TRON prefix. Token arguments stay 20 bytes.
fn tron(a: Address) -> String {
    format!("41{}", hex::encode(a))
}
/// The hash is the TRON transaction ID before and after signing.
#[derive(Clone)]
pub struct Transaction {
    pub json: Value,
    pub bytes: Vec<u8>,
    pub hash: [u8; 32],
    tx: TronTransaction,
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
            60_000,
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
        now.checked_add(lifetime_ms)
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
            lifetime_ms,
            fee,
        )
    }

    fn encode(
        owner: Address,
        call: Call,
        reference: &[u8],
        block: &[u8],
        now: i64,
        lifetime_ms: i64,
        fee: i64,
    ) -> Result<Self, &'static str> {
        let sender = tron(owner);
        let contract = if let Some(data) = call.calldata() {
            trx::build_trigger_contract(&sender, &tron(call.token), data)
        } else {
            let amount = i64::try_from(call.amount)
                .ok()
                .filter(|&n| n > 0)
                .ok_or("expected a positive TRX amount that fits in int64 sun")?;
            trx::build_transfer_contract(&sender, &tron(call.to), &amount.to_string())
        };
        let params = TronTransactionParameters {
            contract: contract.map_err(|_| "invalid TRON contract")?,
            ref_block_bytes: reference.to_vec(),
            ref_block_hash: block.to_vec(),
            timestamp: now,
            // Anychain accepts a duration in milliseconds.
            expiration: lifetime_ms,
            fee_limit: if matches!(call.method, Method::Native) {
                0
            } else {
                fee
            },
            ..Default::default()
        };
        let raw = params
            .to_transaction_raw()
            .map_err(|_| "invalid TRON transaction")?;
        Self::prepare(owner, raw)
    }

    fn prepare(owner: Address, raw: Raw) -> Result<Self, &'static str> {
        let [contract] = raw.contract.as_slice() else {
            return Err("expected one TRON contract");
        };
        let (value, arguments) = decode::contract_value(owner, contract)?;
        let kind = contract.type_.enum_value_or_default().descriptor();
        let mut desc = json!({
            "timestamp": raw.timestamp, "expiration": raw.expiration,
            "ref_block_bytes": hex::encode(&raw.ref_block_bytes),
            "ref_block_hash": hex::encode(&raw.ref_block_hash),
            "contract": [{"type":kind.name(),"parameter":{"type_url":contract.parameter.type_url,"value":value}}]
        });
        if raw.fee_limit != 0 {
            desc["fee_limit"] = json!(raw.fee_limit);
        }
        if !raw.data.is_empty() {
            desc["data"] = json!(hex::encode(&raw.data));
        }
        let encoded = raw
            .write_to_bytes()
            .map_err(|_| "cannot encode TRON raw data")?;
        let hash: [u8; 32] = Sha256::digest(&encoded).into();
        let mut json = json!({"visible":false,"txID":hex::encode(hash),"raw_data_hex":hex::encode(encoded),"raw_data":desc});
        if let Some(args) = arguments {
            json["decoded_call"] = args;
        }
        let tx = TronTransaction {
            raw_data: Some(raw).into(),
            ..Default::default()
        };
        Ok(Self {
            unsigned_json: json.clone(),
            json,
            bytes: tx
                .write_to_bytes()
                .map_err(|_| "cannot encode TRON transaction")?,
            hash,
            owner,
            tx,
        })
    }

    /// Recover the signer from the signature and compare it with the original owner.
    pub fn verify(&self, sig: &[u8]) -> bool {
        self.tx
            .raw_data
            .write_to_bytes()
            .is_ok_and(|raw| Sha256::digest(raw)[..] == self.hash)
            && crate::shared::verify(self.owner, self.hash, sig, false)
    }
    /// Attach an external signature to a copy after checking it.
    pub fn with_signature(&self, sig: &[u8]) -> Result<Self, &'static str> {
        if !self.verify(sig) {
            return Err("invalid owner signature");
        }
        let mut signed = self.clone();
        signed.tx.signature = vec![sig.to_vec()];
        signed.bytes = signed
            .tx
            .write_to_bytes()
            .map_err(|_| "cannot encode signed TRON transaction")?;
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
