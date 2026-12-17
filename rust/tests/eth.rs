use alloy_primitives::U256;
use chainlab::eth::{Address, Call, Method, Params, Transaction, owner, parse_address};
use secp256k1::{Secp256k1, rand};

// Copy a row to add another transaction, including another call to the same method.
// Use 0x + 40 hex digits for addresses.
#[test]
fn transactions() {
    struct Case {
        name: &'static str,
        call: Call,
        params: Params,
    }

    let cases = [
        Case {
            name: "native",
            call: Call {
                method: Method::Native,
                token: [0; 20],
                to: parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid recipient"),
                amount: U256::from(1_000_000_000_000_000_000u64), // 1 ETH in wei
            },
            params: Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 21_000,
            },
        },
        Case {
            name: "transfer",
            call: Call {
                method: Method::Transfer,
                token: parse_address("0x0000000000000000000000000000000000000003")
                    .expect("invalid contract"),
                to: parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid recipient"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            },
        },
        Case {
            name: "approve",
            call: Call {
                method: Method::Approve,
                token: parse_address("0x0000000000000000000000000000000000000003")
                    .expect("invalid contract"),
                to: parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid spender"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            },
        },
        Case {
            name: "transferFrom",
            call: Call {
                method: Method::TransferFrom(
                    parse_address("0x0000000000000000000000000000000000000004")
                        .expect("invalid source"),
                ),
                token: parse_address("0x0000000000000000000000000000000000000003")
                    .expect("invalid contract"),
                to: parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid recipient"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            },
        },
        Case {
            name: "approveFrom",
            call: Call {
                method: Method::ApproveFrom(
                    parse_address("0x0000000000000000000000000000000000000004")
                        .expect("invalid source"),
                ),
                token: parse_address("0x0000000000000000000000000000000000000003")
                    .expect("invalid contract"),
                to: parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid spender"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            },
        },
    ];

    let selected = std::env::var("CHAINLAB_CASE").ok();
    let mut ran = false;
    for case in cases {
        if selected.as_deref().is_some_and(|name| name != case.name) {
            continue;
        }
        println!("case={}", case.name);
        check_transaction(case.call, case.params);
        ran = true;
    }
    assert!(ran, "no transaction matched CHAINLAB_CASE={selected:?}");
}

fn print_signing_input(tx: &Transaction) {
    // Before signing, bytes is the EIP-155 RLP payload.
    assert_eq!(alloy_primitives::keccak256(&tx.bytes).0, tx.hash);
    println!(
        "raw_to_sign_hex={}\nhash_algorithm=Keccak-256\nhash={}",
        hex::encode(&tx.bytes),
        hex::encode(tx.hash)
    );
}

fn check_transaction(call: Call, params: Params) {
    // Generate an ephemeral owner. Never print the private key.
    let (key, public) = Secp256k1::new().generate_keypair(&mut rand::rng());
    let sender = owner(&public);
    let build = |sender, call| Transaction::build_sepolia(sender, call, params).unwrap();
    let tx = build(sender, call);
    print_signing_input(&tx);
    let signed = tx.sign(&key).unwrap();
    println!(
        "signed={}\nbytes={}",
        signed.json,
        hex::encode(signed.bytes)
    );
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
        let tx = Transaction::build(address(1), call).unwrap();
        assert_eq!(alloy_primitives::keccak256(&tx.bytes).0, tx.hash);
        assert_eq!(hex::encode(tx.hash), want);
    }
}

#[test]
#[ignore = "replace the owner and signature placeholders"]
fn external_signature() {
    // Paste Base64 DER directly, paste hex, or use "@/absolute/path/to/public.der" or "@.../public.sec".
    let public_key = "";
    // Fallback when public_key is empty.
    let owner_hex = "0000000000000000000000000000000000000001";
    // Set only one signature. Leave both unset to print the raw signing input and digest.
    let signature_hex = std::env::var("ETH_SIGNATURE").unwrap_or_default(); // R || S || recovery ID
    // DER as Base64, hex or "@/absolute/path/signature.der".
    let signature_der = std::env::var("ETH_SIGNATURE_DER").unwrap_or_default();
    // Copy the call and params values from a transactions row to sign that example.
    let call = Call {
        method: Method::Native,
        token: [0; 20],
        to: parse_address("0x0000000000000000000000000000000000000002").expect("invalid recipient"),
        amount: U256::from(1_000_000_000_000_000_000u64), // 1 ETH in wei
    };
    let params = Params {
        nonce: 9,
        gas_price: 20_000_000_000, // wei per gas
        gas_limit: 21_000,
    };

    let sender = match public_key {
        "" => parse_address(owner_hex).expect("invalid owner"),
        key => chainlab::shared::load_owner(key).expect("invalid signer public key"),
    };
    let tx = Transaction::build_sepolia(sender, call, params).unwrap();
    println!("owner={} unsigned={}", hex::encode(sender), tx.json);
    print_signing_input(&tx);
    if signature_hex.is_empty() && signature_der.is_empty() {
        return;
    }
    let sig = chainlab::shared::load_signature(sender, tx.hash, &signature_hex, &signature_der)
        .expect("invalid external signature");
    let signed = tx.with_signature(&sig).expect("invalid signature");
    println!(
        "signed={}\nbytes={}",
        signed.json,
        hex::encode(signed.bytes)
    );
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
