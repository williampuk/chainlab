use chainlab::eth::{Address, Call, Method, Transaction, owner};
use secp256k1::{Secp256k1, rand};

fn address(last: u8) -> Address {
    let mut a = [0; 20];
    a[19] = last;
    a
}

fn cases() -> [Call; 5] {
    let token_call = Call {
        method: Method::Transfer,
        token: address(3),
        to: address(2),
        amount: 50,
    };
    [
        Call {
            method: Method::Native,
            amount: 1_000_000_000_000_000_000,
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
    ]
}

#[test]
fn transactions() {
    // Generate an ephemeral owner. Never print the private key.
    let (key, public) = Secp256k1::new().generate_keypair(&mut rand::rng());
    let sender = owner(&public);
    for call in cases() {
        let tx = Transaction::build(sender, call).unwrap();
        let signed = tx.sign(&key).unwrap();
        println!(
            "hash={}\n{}\nbytes={}",
            hex::encode(tx.hash),
            signed.json,
            hex::encode(signed.bytes)
        );
        let mut sig = hex::decode(signed.json["signature"].as_str().unwrap()).unwrap();
        assert_eq!(signed.hash, tx.hash);
        assert!(tx.verify(&sig));
        let changed = Transaction::build(
            sender,
            Call {
                amount: call.amount + 1,
                ..call
            },
        )
        .unwrap();
        let wrong = Transaction::build(address(9), call).unwrap();
        assert!(!changed.verify(&sig));
        assert!(!wrong.verify(&sig));
        assert!(!tx.verify(&sig[..64]));
        sig[64] ^= 1;
        assert!(!tx.verify(&sig));
    }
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
    for (call, want) in cases().into_iter().zip(expected) {
        let tx = Transaction::build(address(1), call).unwrap();
        assert_eq!(hex::encode(tx.hash), want);
    }
}

#[test]
#[ignore = "replace the owner and signature placeholders"]
fn external_signature() {
    let owner_hex = "0000000000000000000000000000000000000001";
    let signature_hex = std::env::var("ETH_SIGNATURE").unwrap_or_default(); // R || S || recovery ID
    let sender = hex::decode(owner_hex).unwrap().try_into().unwrap();
    let tx = Transaction::build(sender, cases()[0]).unwrap();
    println!("sign this digest once: {}", hex::encode(tx.hash));
    if signature_hex.is_empty() {
        return;
    }
    assert!(tx.verify(&hex::decode(signature_hex).unwrap()));
}
