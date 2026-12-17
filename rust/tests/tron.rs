use alloy_primitives::U256;
use chainlab::tron::{Address, Call, Method, Transaction, owner, parse_address};
use secp256k1::Secp256k1;
use sha2::{Digest, Sha256};

fn check_transaction(call: Call) {
    let key = secp256k1::SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = owner(&key.public_key(&Secp256k1::new()));
    let build = |sender, call| Transaction::build(sender, call).unwrap();
    let tx = build(sender, call);
    let signed = tx.sign(&key).unwrap();
    let mut sig = hex::decode(signed.json["signature"][0].as_str().unwrap()).unwrap();
    assert_eq!(signed.hash, tx.hash);
    assert!(tx.verify(&sig));
    let changed = build(
        sender,
        Call {
            amount: if call.amount == U256::from(1) {
                U256::from(2)
            } else {
                U256::from(1)
            },
            ..call
        },
    );
    let wrong = build(address(9), call);
    assert!(!changed.verify(&sig));
    assert!(!wrong.verify(&sig));
    assert!(!tx.verify(&sig[..64]));
    sig[64] ^= 1;
    assert!(!tx.verify(&sig));
}

fn address(last: u8) -> Address {
    let mut a = [0; 20];
    a[19] = last;
    a
}

#[test]
fn vectors() {
    // Keep the original synthetic block here so editing a Shasta block ID leaves these hashes stable.
    let expected = [
        "43c0aa0e54d0b28b9fee2c7eb7c5e43828f26ebd10064336dbd2a1a680ba4af0",
        "b85ff13bdb034963166fbdac8b1580593782ad977903126038b96b7e1e34902d",
        "12b4f53dd33ff7d3ebfafdc40d0ed5f20b883171fedd0f3606005efa0f13cc2e",
        "e44b5d006c00334c243328c9c520b6d39634da64eb65b103241216054b951782",
        "14e73c867e0b51e3277f3d02b40f242c8e8429653edbe65135c639b38750cbcb",
    ];
    let token_call = Call {
        method: Method::Transfer,
        token: address(3),
        to: address(2),
        amount: U256::from(50),
    };
    let fixed = [
        Call {
            method: Method::Native,
            amount: U256::from(1_000_000),
            ..token_call
        }, // 1 TRX in sun
        token_call,
        Call {
            method: Method::Approve,
            ..token_call
        },
        Call {
            method: Method::TransferFrom(address(4)),
            ..token_call
        },
        Call {
            method: Method::ApproveFrom(address(4)),
            ..token_call
        },
    ];
    for (call, want) in fixed.into_iter().zip(expected) {
        check_transaction(call);
        let tx = Transaction::build(address(1), call).unwrap();
        assert_eq!(hex::encode(tx.hash), want);
    }
}

// Fixed fingerprints of the original signed envelopes, independent of Shasta inputs.
#[test]
fn signed_vectors() {
    let key = secp256k1::SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = owner(&key.public_key(&Secp256k1::new()));
    for (method, expected) in [
        (
            Method::Native,
            "813c64632183bda5babdb883d346c8a52cbd2314f0d46490ea7032ed1b77d2e8",
        ),
        (
            Method::Transfer,
            "7cd8f3a3823e9b22dd40011b88c04448c3b2be7d0762593754b479892fb82b16",
        ),
    ] {
        let call = Call {
            method,
            token: address(3),
            to: address(2),
            amount: U256::from(50),
        };
        let tx = Transaction::build(sender, call).unwrap();
        let signed = tx.sign(&key).unwrap();
        assert_eq!(hex::encode(Sha256::digest(signed.bytes)), expected);
    }
}

#[test]
fn contract_address() {
    let base58 = "T9yD14Nj9j7xAB4dbGeiX9h8unkKsN8FyA";
    let full = "410000000000000000000000000000000000000005";
    for text in [base58, full, &full[2..]] {
        let token = parse_address(text).unwrap();
        assert_eq!(token, address(5));
        let tx = Transaction::build(
            address(1),
            Call {
                method: Method::Transfer,
                token,
                to: address(2),
                amount: U256::from(50),
            },
        )
        .unwrap();
        assert_eq!(
            tx.json["raw_data"]["contract"][0]["parameter"]["value"]["contract_address"],
            full
        );
    }
    for bad in [
        "T9yD14Nj9j7xAB4dbGeiX9h8unkKsN8FyB",
        "420000000000000000000000000000000000000005",
        "T0",
    ] {
        assert!(parse_address(bad).is_err());
    }
}
