//! Offline legacy Ethereum transactions with EIP-155 replay protection.
use crate::shared;
pub use crate::shared::{Address, Call, Method, owner};
use secp256k1::SecretKey;
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};

/// Accept 20-byte hex with an optional 0x prefix. Case is ignored.
pub fn parse_address(text: &str) -> Result<Address, &'static str> {
    let mut addr = [0; 20];
    hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(text), &mut addr)
        .map_err(|_| "expected 40 Ethereum hex digits with optional 0x")?;
    Ok(addr)
}

// RLP integers omit leading zeros. Zero becomes an empty byte string.
fn minimal(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.iter().take_while(|&&b| b == 0).count()..]
}
fn integer(n: u64) -> Vec<u8> {
    minimal(&n.to_be_bytes()).to_vec()
}

// These fixtures only need a single length byte for long RLP payloads.
fn prefix(base: u8, data: &[u8]) -> Vec<u8> {
    let len = u8::try_from(data.len()).unwrap();
    let mut out = if len <= 55 {
        vec![base + len]
    } else {
        vec![base + 56, len]
    };
    out.extend(data);
    out
}

/// Refresh these values for the sender and call before signing on Sepolia.
#[derive(Clone, Copy)]
pub struct Params {
    /// Next sender sequence number, including pending transactions.
    pub nonce: u64,
    /// Wei paid per unit of gas.
    pub gas_price: u64,
    /// Maximum gas units, based on an estimate for this exact call.
    pub gas_limit: u64,
}

/// The signing hash stays fixed. After signing, bytes holds the wire transaction
/// and json["txID"] identifies it on an explorer.
#[derive(Clone)]
pub struct Transaction {
    pub json: Value,
    pub bytes: Vec<u8>,
    pub hash: [u8; 32],
    owner: Address,
    chain: u64,
    fields: [Vec<u8>; 6],
}
impl Transaction {
    /// Fixed Sepolia inputs for repeatable offline tests.
    pub fn build(owner: Address, call: Call) -> Result<Self, &'static str> {
        Self::on_chain(owner, call, 11155111)
    }
    fn on_chain(owner: Address, call: Call, chain: u64) -> Result<Self, &'static str> {
        let gas_limit = if matches!(call.method, Method::Native) {
            21_000
        } else {
            100_000
        };
        Self::encode(
            owner,
            call,
            chain,
            Params {
                nonce: 9,
                gas_price: 20_000_000_000,
                gas_limit,
            },
        )
    }

    /// Bind the signature to Sepolia using the supplied network state.
    pub fn build_sepolia(owner: Address, call: Call, params: Params) -> Result<Self, &'static str> {
        Self::encode(owner, call, 11_155_111, params)
    }

    fn encode(
        owner: Address,
        call: Call,
        chain: u64,
        params: Params,
    ) -> Result<Self, &'static str> {
        if params.gas_price == 0 || params.gas_limit < 21_000 {
            return Err("expected positive gas price and at least 21000 gas");
        }
        if call.amount <= 0 {
            return Err("expected positive base units");
        }
        // A token call sends zero ETH to the contract. Its data names the recipient and amount.
        let (to, value, data) = match call.calldata() {
            Some(data) => (call.token, 0, data),
            None => (call.to, call.amount as u64, vec![]),
        };
        let fields = [
            integer(params.nonce),
            integer(params.gas_price),
            integer(params.gas_limit),
            to.to_vec(),
            integer(value),
            data,
        ];
        let mut tx = Self {
            owner,
            chain,
            fields,
            json: Value::Null,
            bytes: vec![],
            hash: [0; 32],
        };
        tx.bytes = tx.unsigned();
        tx.hash = Keccak256::digest(&tx.bytes).into();
        tx.json = tx.description();
        Ok(tx)
    }
    fn description(&self) -> Value {
        let mut view = json!({"chainId":self.chain,"from":hex::encode(self.owner),"signingHash":hex::encode(self.hash)});
        for (name, f) in ["nonce", "gasPrice", "gas", "to", "value", "data"]
            .into_iter()
            .zip(&self.fields)
        {
            view[name] = json!(hex::encode(f));
        }
        view
    }
    fn rlp(&self, v: u64, r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut payload = vec![];
        for f in self
            .fields
            .iter()
            .map(Vec::as_slice)
            .chain([integer(v).as_slice(), r, s])
        {
            if f.len() == 1 && f[0] < 128 {
                payload.push(f[0])
            } else {
                payload.extend(prefix(128, f))
            }
        }
        prefix(192, &payload)
    }
    // EIP-155 signs the chain ID and two zeros in place of the signature fields.
    fn unsigned(&self) -> Vec<u8> {
        self.rlp(self.chain, &[], &[])
    }
    /// Recover the signer from the signature and compare it with the original owner.
    pub fn verify(&self, sig: &[u8]) -> bool {
        Keccak256::digest(self.unsigned())[..] == self.hash
            && shared::verify(self.owner, self.hash, sig, true)
    }
    /// Attach an external signature to a copy after checking it.
    pub fn with_signature(&self, sig: &[u8]) -> Result<Self, &'static str> {
        if !self.verify(sig) {
            return Err("invalid owner signature");
        }
        let mut signed = self.clone();
        // v stores the network and the bit needed to recover the signer.
        let v = 35 + 2 * self.chain + u64::from(sig[64]);
        let r = minimal(&sig[..32]);
        let s = minimal(&sig[32..64]);
        signed.bytes = self.rlp(v, r, s);
        signed.json = self.description();
        signed.json["v"] = json!(v);
        signed.json["r"] = json!(hex::encode(r));
        signed.json["s"] = json!(hex::encode(s));
        signed.json["signature"] = json!(hex::encode(sig));
        signed.json["txID"] = json!(hex::encode(Keccak256::digest(&signed.bytes)));
        Ok(signed)
    }
    /// Sign locally without sending anything to a node.
    pub fn sign(&self, key: &SecretKey) -> Result<Self, &'static str> {
        self.with_signature(&shared::sign(key, self.hash))
    }
}

// Public test key and signed bytes from EIP-155.
#[test]
fn eip155() {
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = owner(&key.public_key(&secp256k1::Secp256k1::new()));
    let call = Call {
        method: Method::Native,
        to: [0x35; 20],
        token: [0; 20],
        amount: 1_000_000_000_000_000_000,
    };
    let tx = Transaction::on_chain(sender, call, 1).unwrap();
    assert_eq!(
        hex::encode(tx.sign(&key).unwrap().bytes),
        "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
    );
}
