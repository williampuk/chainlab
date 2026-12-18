//! Offline legacy Ethereum transactions with EIP-155 replay protection.
use crate::shared;
pub use crate::shared::{Address, Call, Method, owner};
use alloy_consensus::{SignableTransaction, TxLegacy, transaction::RlpEcdsaDecodableTx};
use alloy_primitives::{Signature, TxKind, U256, to_eip155_v};
use secp256k1::SecretKey;
use serde_json::{Value, json};

/// Accept 20-byte hex with an optional 0x prefix. Case is ignored.
pub fn parse_address(text: &str) -> Result<Address, &'static str> {
    let mut addr = [0; 20];
    hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(text), &mut addr)
        .map_err(|_| "expected 40 Ethereum hex digits with optional 0x")?;
    Ok(addr)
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
    tx: TxLegacy,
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
        // A token call sends zero ETH to the contract. Its data names the recipient and amount.
        let (to, value, data) = match call.calldata() {
            Some(data) => (call.token, U256::ZERO, data),
            None if call.amount.is_zero() => return Err("expected a positive ETH amount in wei"),
            None => (call.to, call.amount, vec![]),
        };
        let tx = TxLegacy {
            chain_id: Some(chain),
            nonce: params.nonce,
            gas_price: params.gas_price.into(),
            gas_limit: params.gas_limit,
            to: TxKind::Call(to.into()),
            value,
            input: data.into(),
        };
        Ok(Self::prepare(owner, tx))
    }

    fn prepare(owner: Address, tx: TxLegacy) -> Self {
        let mut result = Self {
            owner,
            bytes: tx.encoded_for_signing(),
            hash: tx.signature_hash().into(),
            tx,
            json: Value::Null,
        };
        result.json = result.description();
        result
    }

    /// Return the signing payload and any verified signature from legacy Sepolia RLP.
    pub fn decode_sepolia(
        owner: Address,
        input: &[u8],
    ) -> Result<(Self, Option<Vec<u8>>), &'static str> {
        // Alloy also accepts nonzero r/s in the unsigned decoder. Require an
        // exact signing payload before treating the seventh field as chain ID.
        let tx: TxLegacy = alloy_rlp::decode_exact(input).map_err(|_| "invalid legacy RLP")?;
        if tx.to.is_create() {
            return Err("expected an Ethereum transfer or contract call");
        }
        if tx.chain_id == Some(11_155_111) && tx.encoded_for_signing() == input {
            return Ok((Self::prepare(owner, tx), None));
        }
        let (tx, signature) = TxLegacy::rlp_decode_with_signature(&mut &input[..])
            .map_err(|_| "invalid signed legacy transaction")?;
        if tx.chain_id != Some(11_155_111) {
            return Err("expected a Sepolia EIP-155 transaction");
        }
        let unsigned = Self::prepare(owner, tx);
        let sig = signature.as_rsy().to_vec();
        if unsigned.with_signature(&sig)?.bytes != input {
            return Err("signed Sepolia bytes changed during decoding");
        }
        Ok((unsigned, Some(sig)))
    }

    fn description(&self) -> Value {
        let tx = &self.tx;
        let mut view = json!({
            "chainId": tx.chain_id, "from": hex::encode(self.owner), "signingHash": hex::encode(self.hash),
            "nonce": hex::encode(U256::from(tx.nonce).to_be_bytes_trimmed_vec()),
            "gasPrice": hex::encode(U256::from(tx.gas_price).to_be_bytes_trimmed_vec()),
            "gas": hex::encode(U256::from(tx.gas_limit).to_be_bytes_trimmed_vec()),
            "to": hex::encode(tx.to.to().expect("transfer destination")),
            "value": hex::encode(tx.value.to_be_bytes_trimmed_vec()),
            "data": hex::encode(&tx.input),
            "nonce_decimal": tx.nonce, "gas_limit": tx.gas_limit,
            "gas_price_wei": tx.gas_price.to_string(), "value_wei": tx.value.to_string(),
        });
        if let Some(args) = shared::token_arguments(&tx.input) {
            view["decoded_call"] = args;
        }
        view
    }

    /// Recover the signer from the signature and compare it with the original owner.
    pub fn verify(&self, sig: &[u8]) -> bool {
        self.tx.signature_hash().0 == self.hash && shared::verify(self.owner, self.hash, sig, true)
    }
    /// Attach an external signature to a copy after checking it.
    pub fn with_signature(&self, sig: &[u8]) -> Result<Self, &'static str> {
        if !self.verify(sig) {
            return Err("invalid owner signature");
        }
        let signature = Signature::try_from(sig).map_err(|_| "invalid signature")?;
        let tx = self.tx.clone().into_signed(signature);
        let mut signed = self.clone();
        signed.bytes.clear();
        tx.rlp_encode(&mut signed.bytes);
        signed.json = self.description();
        signed.json["v"] = json!(to_eip155_v(
            sig[64],
            self.tx.chain_id.expect("EIP-155 chain")
        ));
        signed.json["r"] = json!(hex::encode(signature.r().to_be_bytes_trimmed_vec()));
        signed.json["s"] = json!(hex::encode(signature.s().to_be_bytes_trimmed_vec()));
        signed.json["signature"] = json!(hex::encode(sig));
        signed.json["txID"] = json!(hex::encode(tx.hash()));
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
        amount: U256::from(1_000_000_000_000_000_000u64),
    };
    let tx = Transaction::on_chain(sender, call, 1).unwrap();
    assert_eq!(
        hex::encode(tx.sign(&key).unwrap().bytes),
        "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
    );
}
