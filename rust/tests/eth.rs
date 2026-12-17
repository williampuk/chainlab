use alloy_primitives::U256;
use chainlab::eth::{Address, Call, Method, Transaction, owner, parse_address};
use secp256k1::Secp256k1;

fn check_transaction(call: Call) {
    let key = secp256k1::SecretKey::from_byte_array([0x46; 32]).unwrap();
    let sender = owner(&key.public_key(&Secp256k1::new()));
    let build = |sender, call| Transaction::build(sender, call).unwrap();
    let tx = build(sender, call);
    let signed = tx.sign(&key).unwrap();
    let mut sig = hex::decode(signed.json["signature"].as_str().unwrap()).unwrap();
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
    let expected = [
        "2d528347e833165d42d61f2772aad8c80e7dfe046e3d074465b8a74e5421a3b0",
        "a7f786278222cccc1b4e0b1c96c6a353f23100124925b843412c7ee41ddc3af1",
        "8a3c00a10e83d1147526943d5d2ab27652e26dc1d1fc63e680555283c47ca5d4",
        "0fa1421549d4072f4e853afdd4bad3eb839a6791076aaea5538b1039d185bbb2",
        "1e915a7f46be38c37c996c9b2112bae164fc2de167d215445a8c47a5eb07f88a",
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
            amount: U256::from(1_000_000_000_000_000_000u64),
            ..token_call
        }, // 1 ETH in wei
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
        assert_eq!(alloy_primitives::keccak256(&tx.bytes).0, tx.hash);
        assert_eq!(hex::encode(tx.hash), want);
    }
}

#[test]
fn contract_address() {
    let raw = "1234567890abcdef1234567890abcdef12345678";
    for text in [raw, &format!("0x{raw}")] {
        let token = parse_address(text).unwrap();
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
        assert_eq!(tx.json["to"], raw);
    }
    for bad in ["0x1234", &format!("41{raw}"), &format!("z{}", &raw[1..])] {
        assert!(parse_address(bad).is_err());
    }
}
