use super::{Address, Raw, Transaction, TronTransaction, tron};
use anychain_tron::protocol::{
    Tron::transaction::{Contract, contract::ContractType},
    balance_contract::TransferContract,
    smart_contract::TriggerSmartContract,
};
use protobuf::{EnumFull, Message};
use serde_json::{Value, json};

fn unknown(m: &impl Message) -> bool {
    m.unknown_fields().iter().next().is_some()
}

fn payload<M: Message>(bytes: &[u8]) -> Result<M, &'static str> {
    let value = M::parse_from_bytes(bytes).map_err(|_| "invalid TRON contract payload")?;
    if unknown(&value) || !value.write_to_bytes().is_ok_and(|b| b == bytes) {
        return Err("unsupported TRON contract encoding");
    }
    Ok(value)
}

pub(super) fn contract_value(
    owner: Address,
    c: &Contract,
) -> Result<(Value, Option<Value>), &'static str> {
    let param = c
        .parameter
        .as_ref()
        .ok_or("missing TRON contract parameter")?;
    let kind = c
        .type_
        .enum_value()
        .map_err(|_| "invalid TRON contract type")?;
    if unknown(c)
        || unknown(param)
        || c.Permission_id != 0
        || !c.provider.is_empty()
        || !c.ContractName.is_empty()
        || param.type_url != format!("type.googleapis.com/protocol.{}", kind.descriptor().name())
    {
        return Err("expected a default-permission TRON contract with matching type");
    }
    let sender = tron(owner);
    let address = |a: &[u8]| a.len() == 21 && a[0] == 0x41;
    match kind {
        ContractType::TransferContract => {
            let p: TransferContract = payload(&param.value)?;
            if hex::encode(&p.owner_address) != sender || !address(&p.to_address) || p.amount <= 0 {
                return Err("invalid TRX transfer or mismatched owner");
            }
            Ok((
                json!({"owner_address":sender, "to_address":hex::encode(p.to_address), "amount":p.amount}),
                None,
            ))
        }
        ContractType::TriggerSmartContract => {
            let p: TriggerSmartContract = payload(&param.value)?;
            if hex::encode(&p.owner_address) != sender || !address(&p.contract_address) {
                return Err("invalid contract address or mismatched owner");
            }
            if p.call_value != 0 || p.call_token_value != 0 || p.token_id != 0 {
                return Err("TRON calls with attached funds are unsupported");
            }
            Ok((
                json!({"owner_address":sender, "contract_address":hex::encode(p.contract_address), "data":hex::encode(&p.data)}),
                crate::shared::token_arguments(&p.data),
            ))
        }
        _ => Err("unsupported TRON contract type"),
    }
}

impl Transaction {
    /// Decode raw_data or a single-owner envelope without refreshing any fields.
    /// The block reference is preserved. TRON has no embedded chain ID.
    pub fn decode(owner: Address, input: &[u8]) -> Result<(Self, Option<Vec<u8>>), &'static str> {
        // Both messages start with bytes, but only raw_data has a contract.
        let (raw, envelope, signature) = match Raw::parse_from_bytes(input) {
            Ok(raw) if !raw.contract.is_empty() => (raw, false, None),
            _ => {
                let mut wire = TronTransaction::parse_from_bytes(input)
                    .map_err(|_| "invalid TRON transaction")?;
                if wire.signature.len() > 1 {
                    return Err("expected a single-owner TRON transaction");
                }
                (
                    wire.raw_data.take().ok_or("missing TRON raw_data")?,
                    true,
                    wire.signature.pop(),
                )
            }
        };
        if unknown(&raw)
            || raw.ref_block_bytes.len() != 2
            || raw.ref_block_hash.len() != 8
            || raw.timestamp <= 0
            || raw.expiration <= raw.timestamp
            || raw.fee_limit < 0
            || raw.ref_block_num != 0
            || !raw.auths.is_empty()
            || !raw.scripts.is_empty()
        {
            return Err("invalid or unsupported TRON raw_data");
        }
        let unsigned = Self::prepare(owner, raw)?;
        let unchanged = match &signature {
            Some(sig) => unsigned.with_signature(sig)?.bytes == input,
            None if envelope => unsigned.bytes == input,
            None => unsigned.json["raw_data_hex"] == hex::encode(input),
        };
        if !unchanged {
            return Err("TRON bytes changed during decoding");
        }
        Ok((unsigned, signature))
    }
}
