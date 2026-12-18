use super::{Result, signing::decode_raw};
use alloy_primitives::U256;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use chainlab::{
    eth,
    shared::{Call, Method},
    tron,
};
use secp256k1::{Secp256k1, SecretKey};

// Fixed inputs independent of both editable utilities.
#[test]
fn decode_transactions() -> Result<()> {
    let key = SecretKey::from_byte_array([0x46; 32])?;
    let owner = eth::owner(&key.public_key(&Secp256k1::new()));
    let call = Call {
        method: Method::ApproveFrom([4; 20]),
        token: [3; 20],
        to: [2; 20],
        amount: U256::MAX,
    };
    let eth = eth::Transaction::build(owner, call)?;
    let signed_eth = eth.sign(&key)?;
    let tron = tron::Transaction::build(owner, call)?;
    let signed_tron = tron.sign(&key)?;
    let raw = hex::decode(tron.json["raw_data_hex"].as_str().unwrap())?;

    for input in [&eth.bytes, &signed_eth.bytes] {
        let (tx, sig) = eth::Transaction::decode_sepolia(owner, input)?;
        assert_eq!(tx.json, eth.json);
        assert_eq!(tx.bytes, eth.bytes);
        assert_eq!(tx.hash, eth.hash);
        assert_eq!(sig.is_some(), input == &signed_eth.bytes);
    }
    for input in [&raw, &tron.bytes, &signed_tron.bytes] {
        let (tx, sig) = tron::Transaction::decode(owner, input)?;
        assert_eq!(tx.json, tron.json);
        assert_eq!(tx.bytes, tron.bytes);
        assert_eq!(tx.hash, tron.hash);
        assert_eq!(sig.is_some(), input == &signed_tron.bytes);
        assert!(tron::Transaction::decode([0; 20], input).is_err());
    }
    for input in [
        &eth.bytes,
        &signed_eth.bytes,
        &raw,
        &tron.bytes,
        &signed_tron.bytes,
    ] {
        for text in [
            hex::encode(input),
            format!("0x{}", hex::encode(input)),
            STANDARD.encode(input),
            STANDARD_NO_PAD.encode(input),
        ] {
            assert_eq!(decode_raw(&text)?, *input);
        }
    }
    for view in [&eth.json, &tron.json] {
        let args = &view["decoded_call"];
        assert_eq!(args["amount_base_units"], U256::MAX.to_string());
        assert_eq!(args["spender"], hex::encode(call.to));
        assert_eq!(args["from"], hex::encode([4; 20]));
    }
    let mut wrong_chain = eth.bytes.clone();
    let last = wrong_chain.len() - 3;
    wrong_chain[last] ^= 1;
    let mut trailing = eth.bytes.clone();
    trailing.push(0);
    for bad in [
        &[][..],
        &wrong_chain,
        &trailing,
        &tron.bytes,
        &signed_eth.bytes[..signed_eth.bytes.len() - 1],
    ] {
        assert!(eth::Transaction::decode_sepolia(owner, bad).is_err());
    }
    assert!(eth::Transaction::decode_sepolia([0; 20], &signed_eth.bytes).is_err());
    let mut trailing = raw;
    trailing.push(0);
    for bad in [
        &[][..],
        &trailing,
        &signed_tron.bytes[..signed_tron.bytes.len() - 1],
        &eth.bytes,
    ] {
        assert!(tron::Transaction::decode(owner, bad).is_err());
    }
    Ok(())
}
