//! Run check_testnets.py to replace the saved inputs with live node responses.
use chainlab::{eth, tron};
use secp256k1::{Secp256k1, SecretKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
fn testnets() {
    let input: Value = match std::env::var("CHAINLAB_INPUT") {
        Ok(data) => serde_json::from_str(&data).unwrap(),
        Err(_) => json!({
            "Block":"00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
            "Now":1797221454000_i64,"Nonce":24,"GasPrice":1015644,"GasLimit":21000
        }),
    };
    let id = input["Block"].as_str().unwrap();
    let block = hex::decode(id).unwrap().try_into().unwrap();
    let now = input["Now"].as_i64().unwrap();
    let params = eth::Params {
        nonce: input["Nonce"].as_u64().unwrap(),
        gas_price: input["GasPrice"].as_u64().unwrap(),
        gas_limit: input["GasLimit"].as_u64().unwrap(),
    };
    // Public EIP-155 test key. Never fund this account.
    let key = SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = eth::owner(&key.public_key(&Secp256k1::new()));
    assert_eq!(
        hex::encode(sender),
        "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
    );

    // Native means one wei on Ethereum and one sun on TRON.
    let call = eth::Call {
        method: eth::Method::Native,
        to: [0x22; 20],
        token: [0; 20],
        amount: 1,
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

    let mut trx = tron::Transaction::build_shasta(sender, call, block, now, 0).unwrap();
    // Editing the inspection view must not change the signed transaction.
    trx.json = Value::Null;
    let signed_trx = trx.sign(&key).unwrap();
    let raw = &signed_trx.json["raw_data"];
    assert_eq!(raw["ref_block_bytes"], &id[12..16]);
    assert_eq!(raw["ref_block_hash"], &id[16..32]);
    assert_eq!(raw["expiration"], now + 60000);
    assert!(tron::Transaction::build_shasta(sender, call, [0; 32], now, 0).is_err());

    // Placeholder contract and example fee caps. No contract is executed.
    let mut contract = [0; 20];
    contract[19] = 3;
    let token = eth::Call {
        method: eth::Method::Transfer,
        token: contract,
        amount: 50,
        ..call
    };
    let token_params = eth::Params {
        gas_limit: 100_000,
        ..params
    };
    let erc = eth::Transaction::build_sepolia(sender, token, token_params).unwrap();
    let signed_erc = erc.sign(&key).unwrap();
    let trc = tron::Transaction::build_shasta(sender, token, block, now, 100_000_000).unwrap();
    let signed_trc = trc.sign(&key).unwrap();
    assert!(tron::Transaction::build_shasta(sender, token, block, now, 0).is_err());
    let raw = &signed_trc.json["raw_data"];
    assert_eq!(raw["fee_limit"], 100_000_000);
    assert_eq!(
        raw["contract"][0]["parameter"]["value"]["data"],
        signed_erc.json["data"]
    );
    assert!(
        signed_erc.json["data"]
            .as_str()
            .unwrap()
            .starts_with("a9059cbb")
    );

    // Compare fingerprints without printing broadcastable transactions.
    println!(
        "signed fingerprints {} {} {} {}",
        hex::encode(Sha256::digest(signed.bytes)),
        hex::encode(Sha256::digest(signed_trx.bytes)),
        hex::encode(Sha256::digest(signed_erc.bytes)),
        hex::encode(Sha256::digest(signed_trc.bytes))
    );
}
