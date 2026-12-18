use super::{Result, Transaction};
use bitcoin::{
    Address, EcdsaSighashType, Network, ScriptBuf, TxOut, WPubkeyHash, Witness,
    hashes::{Hash, sha256d},
    psbt,
    script::PushBytesBuf,
    sighash::SighashCache,
};
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey, ecdsa::Signature};

#[derive(Clone)]
pub struct SigningInput {
    pub value_sat: u64,
    pub nested: bool,
    pub signed: bool,
    pub key_hash: WPubkeyHash,
    pub raw: Vec<u8>,
    pub hash: [u8; 32],
}

impl SigningInput {
    pub fn owner(&self, network: Network) -> Address {
        let program = ScriptBuf::new_p2wpkh(&self.key_hash);
        let script = if self.nested {
            program.to_p2sh()
        } else {
            program
        };
        Address::from_script(&script, network).expect("standard key spend")
    }

    pub(super) fn new(
        meta: &psbt::Input,
        utxo: &TxOut,
        i: usize,
        cache: &mut SighashCache<&bitcoin::Transaction>,
    ) -> Result<Self> {
        let all = EcdsaSighashType::All;
        if meta.ecdsa_hash_ty()? != all {
            return Err("only SIGHASH_ALL is supported".into());
        }
        if meta.final_script_sig.is_some()
            || meta.final_script_witness.is_some()
            || meta.witness_script.is_some()
            || meta.partial_sigs.len() > 1
            || meta.tap_key_sig.is_some()
            || !meta.tap_script_sigs.is_empty()
        {
            return Err("expected unfinalized single-key SegWit v0 input".into());
        }
        let nested = utxo.script_pubkey.is_p2sh();
        let program = match (nested, &meta.redeem_script) {
            (true, Some(script)) if script.to_p2sh() == utxo.script_pubkey => script,
            (false, None) => &utxo.script_pubkey,
            _ => return Err("missing, unexpected or mismatched redeem script".into()),
        };
        let code = program
            .p2wpkh_script_code()
            .ok_or("expected P2WPKH or P2SH-P2WPKH")?;
        let mut raw = Vec::new();
        cache.segwit_v0_encode_signing_data_to(&mut raw, i, &code, utxo.value, all)?;
        let input = Self {
            value_sat: utxo.value.to_sat(),
            nested,
            signed: !meta.partial_sigs.is_empty(),
            key_hash: WPubkeyHash::from_slice(&program.as_bytes()[2..])?,
            hash: sha256d::Hash::hash(&raw).to_byte_array(),
            raw,
        };
        if let Some((key, sig)) = meta.partial_sigs.first_key_value()
            && (!key.compressed
                || sig.sighash_type != all
                || !input.verify(&key.to_bytes(), &sig.signature.serialize_der()))
        {
            return Err("invalid embedded signature".into());
        }
        Ok(input)
    }

    /// Bind a compressed key to the verified witness program.
    pub fn matches(&self, key: &PublicKey) -> bool {
        WPubkeyHash::hash(&key.serialize()) == self.key_hash
    }

    /// Check a compressed public key and low-S DER without a sighash byte.
    pub fn verify(&self, public_key: &[u8], der: &[u8]) -> bool {
        if public_key.len() != 33 {
            return false;
        }
        let (Ok(key), Ok(sig)) = (PublicKey::from_slice(public_key), Signature::from_der(der))
        else {
            return false;
        };
        self.matches(&key)
            && Secp256k1::verification_only()
                .verify_ecdsa(Message::from_digest(self.hash), &sig, &key)
                .is_ok()
    }
}

impl Transaction {
    pub fn sign(&self, i: usize, key: &SecretKey) -> Result<Self> {
        let input = self.inputs.get(i).ok_or("invalid input index")?;
        let secp = Secp256k1::signing_only();
        let sig = secp.sign_ecdsa(Message::from_digest(input.hash), key);
        self.with_signature(i, &key.public_key(&secp), &sig.serialize_der())
    }

    /// Return a new PSBT with one verified partial signature.
    pub fn with_signature(&self, i: usize, key: &PublicKey, der: &[u8]) -> Result<Self> {
        let input = self.inputs.get(i).ok_or("invalid input index")?;
        let mut sig = Signature::from_der(der)?;
        sig.normalize_s();
        if input.signed || !input.verify(&key.serialize(), &sig.serialize_der()) {
            return Err("already signed or wrong signature for input".into());
        }
        let key = bitcoin::PublicKey::from_slice(&key.serialize())?;
        let sig = bitcoin::ecdsa::Signature::sighash_all(
            bitcoin::secp256k1::ecdsa::Signature::from_compact(&sig.serialize_compact())?,
        );
        let mut result = self.clone();
        result.packet.inputs[i].partial_sigs.insert(key, sig);
        result.inputs[i].signed = true;
        Ok(result)
    }

    /// Finalize a copy for wire serialization. bytes() always returns a PSBT.
    pub fn extract(&self) -> Result<bitcoin::Transaction> {
        let mut packet = self.packet.clone();
        for meta in &mut packet.inputs {
            let (key, sig) = meta
                .partial_sigs
                .first_key_value()
                .ok_or("missing signature")?;
            meta.final_script_witness = Some(Witness::p2wpkh(sig, &key.inner));
            if let Some(redeem) = &meta.redeem_script {
                let mut script = ScriptBuf::new();
                script.push_slice(PushBytesBuf::try_from(redeem.to_bytes())?);
                meta.final_script_sig = Some(script);
            }
        }
        Ok(packet.extract_tx()?)
    }
}
