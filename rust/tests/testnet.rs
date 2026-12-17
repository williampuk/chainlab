//! Run check_testnets.py to replace the saved inputs with live node responses.
//! Each example uses the public EIP-155 test key. Never fund that account.
use alloy_primitives::U256;
use chainlab::{eth, tron};
use secp256k1::{Secp256k1, SecretKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn testnets() {
    let live: Value = match std::env::var("CHAINLAB_INPUT") {
        Ok(data) => serde_json::from_str(&data).unwrap(),
        Err(_) => Value::Null,
    };
    // Compare fingerprints without printing broadcastable transactions.
    println!(
        "signed fingerprints {} {} {} {}",
        sepolia_eth(&live),
        shasta_trx(&live),
        sepolia_erc20(&live),
        shasta_trc20(&live)
    );
}

#[test]
fn public_example_account() {
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = eth::owner(&key.public_key(&Secp256k1::new()));
    assert_eq!(
        hex::encode(sender),
        "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
    );
}

fn sepolia_eth(live: &Value) -> String {
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = eth::owner(&key.public_key(&Secp256k1::new()));
    let call = eth::Call {
        method: eth::Method::Native,
        to: [0x22; 20],
        token: [0; 20],
        amount: U256::from(1), // wei
    };
    let params = eth::Params {
        nonce: live["Nonce"].as_u64().unwrap_or(24),
        gas_price: live["GasPrice"].as_u64().unwrap_or(1_015_644),
        gas_limit: live["GasLimit"].as_u64().unwrap_or(21_000),
    };
    let tx = eth::Transaction::build_sepolia(sender, call, params).unwrap();
    let signed = tx.sign(&key).unwrap();
    assert_eq!(signed.json["chainId"], 11_155_111);
    assert!(
        eth::Transaction::build_sepolia(
            sender,
            call,
            eth::Params {
                gas_price: 0,
                ..params
            }
        )
        .is_err()
    );
    hex::encode(Sha256::digest(signed.bytes))
}

fn shasta_trx(live: &Value) -> String {
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = tron::owner(&key.public_key(&Secp256k1::new()));
    let call = tron::Call {
        method: tron::Method::Native,
        to: [0x22; 20],
        token: [0; 20],
        amount: U256::from(1), // sun
    };
    let id = live["Block"]
        .as_str()
        .unwrap_or("00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565");
    let block = hex::decode(id).unwrap().try_into().unwrap();
    let now = live["Now"].as_i64().unwrap_or(1_797_221_454_000); // Unix ms
    let lifetime_ms = 60_000;
    let mut tx =
        tron::Transaction::build_shasta_with_lifetime(sender, call, block, now, lifetime_ms, 0)
            .unwrap();
    // Editing the inspection view must not change the signed transaction.
    tx.json = Value::Null;
    let signed = tx.sign(&key).unwrap();
    let raw = &signed.json["raw_data"];
    assert_eq!(raw["ref_block_bytes"], &id[12..16]);
    assert_eq!(raw["ref_block_hash"], &id[16..32]);
    assert_eq!(raw["expiration"], now + lifetime_ms);
    assert!(tron::Transaction::build_shasta(sender, call, [0; 32], now, 0).is_err());
    hex::encode(Sha256::digest(signed.bytes))
}

fn sepolia_erc20(live: &Value) -> String {
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = eth::owner(&key.public_key(&Secp256k1::new()));
    let call = eth::Call {
        method: eth::Method::Transfer,
        token: eth::parse_address("0x0000000000000000000000000000000000000003").unwrap(),
        to: [0x22; 20],
        amount: "50".parse().expect("token base units"),
    };
    let params = eth::Params {
        nonce: live["Nonce"].as_u64().unwrap_or(24),
        gas_price: live["GasPrice"].as_u64().unwrap_or(1_015_644),
        gas_limit: 100_000, // The live gas estimate only covers the native transfer.
    };
    let tx = eth::Transaction::build_sepolia(sender, call, params).unwrap();
    let signed = tx.sign(&key).unwrap();
    assert_transfer_data(&signed.json["data"], call.to, call.amount);
    hex::encode(Sha256::digest(signed.bytes))
}

fn shasta_trc20(live: &Value) -> String {
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = tron::owner(&key.public_key(&Secp256k1::new()));
    let call = tron::Call {
        method: tron::Method::Transfer,
        token: tron::parse_address("410000000000000000000000000000000000000003").unwrap(),
        to: [0x22; 20],
        amount: "50".parse().expect("token base units"),
    };
    let id = live["Block"]
        .as_str()
        .unwrap_or("00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565");
    let block = hex::decode(id).unwrap().try_into().unwrap();
    let now = live["Now"].as_i64().unwrap_or(1_797_221_454_000); // Unix ms
    let lifetime_ms = 60_000;
    let fee_limit_sun = 100_000_000;
    let tx = tron::Transaction::build_shasta_with_lifetime(
        sender,
        call,
        block,
        now,
        lifetime_ms,
        fee_limit_sun,
    )
    .unwrap();
    let signed = tx.sign(&key).unwrap();
    assert!(tron::Transaction::build_shasta(sender, call, block, now, 0).is_err());
    let raw = &signed.json["raw_data"];
    assert_eq!(raw["fee_limit"], fee_limit_sun);
    assert_transfer_data(
        &raw["contract"][0]["parameter"]["value"]["data"],
        call.to,
        call.amount,
    );
    hex::encode(Sha256::digest(signed.bytes))
}

// Check each transfer against its own arguments, even when the two chains differ.
fn assert_transfer_data(data: &Value, to: [u8; 20], amount: U256) {
    assert_eq!(
        data,
        &format!("a9059cbb{:0>64}{amount:064x}", hex::encode(to))
    );
}
