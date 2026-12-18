//! Offline BIP174 PSBTs for native and nested SegWit key spends.
use bitcoin::{
    Address, Amount, CompressedPublicKey, EcdsaSighashType, Network, OutPoint, ScriptBuf, Sequence,
    TxIn, TxOut, absolute, psbt::Psbt, sighash::SighashCache, transaction::Version,
};
use secp256k1::PublicKey;
use std::collections::HashSet;

mod sign;
pub use sign::SigningInput;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub struct Input<'a> {
    pub txid: &'a str, // Display order, 64 hex digits.
    pub vout: u32,
    pub sequence: u32,
    pub value_sat: u64,
    pub owner: &'a str,
    pub redeem_script: Option<ScriptBuf>, // Only for P2SH-P2WPKH.
}

pub struct Output<'a> {
    pub to: &'a str,
    pub value_sat: u64,
}

pub struct Call<'a> {
    pub inputs: Vec<Input<'a>>,
    pub outputs: Vec<Output<'a>>, // Include change explicitly.
}

pub struct Params {
    pub network: Network,
    pub lock_time: u32,
    pub fee_sat: u64, // Must match inputs minus outputs.
}

#[derive(Clone)]
pub struct Transaction {
    packet: Psbt,
    inputs: Vec<SigningInput>,
    fee_sat: u64,
}

/// Return the address and any required redeem script for a compressed key.
pub fn owner(key: &PublicKey, nested: bool, network: Network) -> (Address, Option<ScriptBuf>) {
    let key = CompressedPublicKey::from_slice(&key.serialize()).expect("valid compressed point");
    let native = Address::p2wpkh(&key, network);
    if nested {
        (
            Address::p2shwpkh(&key, network),
            Some(native.script_pubkey()),
        )
    } else {
        (native, None)
    }
}

fn script(address: &str, network: Network) -> Result<ScriptBuf> {
    Ok(address
        .parse::<Address<_>>()?
        .require_network(network)?
        .script_pubkey())
}

impl Transaction {
    pub fn build(call: Call<'_>, params: Params) -> Result<Self> {
        let mut tx = bitcoin::Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::from_consensus(params.lock_time),
            input: Vec::new(),
            output: Vec::new(),
        };
        for input in &call.inputs {
            tx.input.push(TxIn {
                previous_output: OutPoint::new(input.txid.parse()?, input.vout),
                sequence: Sequence(input.sequence),
                ..Default::default()
            });
        }
        for out in call.outputs {
            if out.value_sat == 0 {
                return Err("payment must be positive".into());
            }
            tx.output.push(TxOut {
                value: Amount::from_sat(out.value_sat),
                script_pubkey: script(out.to, params.network)?,
            });
        }
        let mut packet = Psbt::from_unsigned_tx(tx)?;
        for (meta, input) in packet.inputs.iter_mut().zip(call.inputs) {
            meta.witness_utxo = Some(TxOut {
                value: Amount::from_sat(input.value_sat),
                script_pubkey: script(input.owner, params.network)?,
            });
            meta.redeem_script = input.redeem_script;
            meta.sighash_type = Some(EcdsaSighashType::All.into());
        }
        let result = Self::inspect(packet)?;
        if result.fee_sat != params.fee_sat {
            return Err(format!(
                "actual fee {} sat differs from requested {} sat, check change",
                result.fee_sat, params.fee_sat
            )
            .into());
        }
        Ok(result)
    }

    /// Decode a PSBT and verify any existing partial signatures.
    pub fn decode(mut data: &[u8]) -> Result<Self> {
        let packet = Psbt::deserialize_from_reader(&mut data)?;
        if !data.is_empty() {
            return Err("trailing PSBT data".into());
        }
        Self::inspect(packet)
    }

    fn inspect(packet: Psbt) -> Result<Self> {
        let tx = &packet.unsigned_tx;
        if packet.version != 0 || tx.input.is_empty() || tx.output.is_empty() {
            return Err("expected PSBT v0 with inputs and outputs".into());
        }
        let mut seen = HashSet::new();
        let mut total = 0;
        let mut inputs = Vec::new();
        let mut cache = SighashCache::new(tx);
        for (i, meta) in packet.inputs.iter().enumerate() {
            let op = tx.input[i].previous_output;
            if op.is_null() || !seen.insert(op) {
                return Err("duplicate or null outpoint".into());
            }
            let utxo = meta.witness_utxo.as_ref().ok_or("missing witness UTXO")?;
            if let Some(parent) = &meta.non_witness_utxo
                && (parent.compute_txid() != op.txid
                    || parent.output.get(op.vout as usize) != Some(utxo))
            {
                return Err("conflicting UTXOs".into());
            }
            let value = utxo.value.to_sat();
            if value == 0 || value > Amount::MAX_MONEY.to_sat() - total {
                return Err("invalid witness UTXO amount".into());
            }
            total += value;
            inputs.push(
                SigningInput::new(meta, utxo, i, &mut cache)
                    .map_err(|e| format!("input {i}: {e}"))?,
            );
        }
        for out in &tx.output {
            total = total
                .checked_sub(out.value.to_sat())
                .ok_or("insufficient inputs")?;
        }
        Ok(Self {
            packet,
            inputs,
            fee_sat: total,
        })
    }

    pub fn fee_sat(&self) -> u64 {
        self.fee_sat
    }
    pub fn unsigned_tx(&self) -> &bitcoin::Transaction {
        &self.packet.unsigned_tx
    }
    pub fn inputs(&self) -> &[SigningInput] {
        &self.inputs
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.packet.serialize()
    }
}
