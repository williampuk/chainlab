use alloy_primitives::U256;
use chainlab::tron::{Address, Call, Method, Transaction, owner, parse_address};
use secp256k1::{Secp256k1, rand};
use sha2::{Digest, Sha256};

// Copy a row to add another transaction, including another call to the same method.
// Use T... Base58Check or 41-prefixed hex for addresses.
#[test]
fn transactions() {
    struct Case {
        name: &'static str,
        call: Call,
        params: ShastaParams,
    }

    let cases = [
        Case {
            name: "native",
            call: Call {
                method: Method::Native,
                token: [0; 20],
                to: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH").expect("invalid recipient"),
                amount: U256::from(1_000_000), // 1 TRX in sun
            },
            params: ShastaParams {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 0,
            },
        },
        Case {
            name: "transfer",
            call: Call {
                method: Method::Transfer,
                token: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                    .expect("invalid contract"),
                to: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH").expect("invalid recipient"),
                amount: "50".parse().expect("token base units"),
            },
            params: ShastaParams {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
        Case {
            name: "approve",
            call: Call {
                method: Method::Approve,
                token: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                    .expect("invalid contract"),
                to: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH").expect("invalid spender"),
                amount: "50".parse().expect("token base units"),
            },
            params: ShastaParams {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
        Case {
            name: "transferFrom",
            call: Call {
                method: Method::TransferFrom(
                    parse_address("410000000000000000000000000000000000000004")
                        .expect("invalid source"),
                ),
                token: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                    .expect("invalid contract"),
                to: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH").expect("invalid recipient"),
                amount: "50".parse().expect("token base units"),
            },
            params: ShastaParams {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
        Case {
            name: "approveFrom",
            call: Call {
                method: Method::ApproveFrom(
                    parse_address("410000000000000000000000000000000000000004")
                        .expect("invalid source"),
                ),
                token: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                    .expect("invalid contract"),
                to: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH").expect("invalid spender"),
                amount: "50".parse().expect("token base units"),
            },
            params: ShastaParams {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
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

struct ShastaParams {
    block_id_hex: &'static str,
    timestamp_ms: i64,
    lifetime_ms: i64,
    fee_limit_sun: i64,
}

impl ShastaParams {
    fn build(&mut self, sender: Address, call: Call) -> Transaction {
        let mut block_id = [0_u8; 32];
        hex::decode_to_slice(self.block_id_hex, &mut block_id)
            .expect("block_id_hex must contain exactly 64 hex digits without 0x");
        if self.timestamp_ms == 0 {
            self.timestamp_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
        }
        Transaction::build_shasta_with_lifetime(
            sender,
            call,
            block_id,
            self.timestamp_ms,
            self.lifetime_ms,
            self.fee_limit_sun,
        )
        .expect("invalid Shasta transaction")
    }
}

fn print_signing_input(tx: &Transaction) {
    // Only the inner raw_data is hashed. bytes contains the outer transaction.
    let raw_hex = tx.json["raw_data_hex"]
        .as_str()
        .expect("missing raw_data_hex");
    let raw = hex::decode(raw_hex).expect("invalid raw_data_hex");
    assert_eq!(Sha256::digest(raw)[..], tx.hash);
    println!(
        "raw_to_sign_hex={raw_hex}\nhash_algorithm=SHA-256\nhash={}",
        hex::encode(tx.hash)
    );
}

fn check_transaction(call: Call, mut params: ShastaParams) {
    // Generate an ephemeral owner. Never print the private key.
    let (key, public) = Secp256k1::new().generate_keypair(&mut rand::rng());
    let sender = owner(&public);
    let tx = params.build(sender, call);
    print_signing_input(&tx);
    let signed = tx.sign(&key).unwrap();
    println!(
        "signed={}\nbytes={}",
        signed.json,
        hex::encode(signed.bytes)
    );
    let mut sig = hex::decode(signed.json["signature"][0].as_str().unwrap()).unwrap();
    assert_eq!(signed.hash, tx.hash);
    assert!(tx.verify(&sig));
    let changed = params.build(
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
    let wrong = params.build(address(9), call);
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
#[ignore = "replace the owner and signature placeholders"]
fn external_signature() {
    // Paste Base64 DER directly, paste hex, or use "@/absolute/path/to/public.der" or "@.../public.sec".
    let public_key = "";
    // Fallback when public_key is empty.
    let owner_hex = "0000000000000000000000000000000000000001";
    // Set only one signature. Leave both unset to print the raw signing input and digest.
    let signature_hex = std::env::var("TRON_SIGNATURE").unwrap_or_default(); // R || S || recovery ID
    // DER as Base64, hex or "@/absolute/path/signature.der".
    let signature_der = std::env::var("TRON_SIGNATURE_DER").unwrap_or_default();
    // Copy the call and params values from a transactions row to sign that example.
    let call = Call {
        method: Method::Native,
        token: [0; 20],
        to: parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH").expect("invalid recipient"),
        amount: U256::from(1_000_000), // 1 TRX in sun
    };
    let mut params = ShastaParams {
        block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
        timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
        lifetime_ms: 60_000,             // ms until expiration
        fee_limit_sun: 0,
    };

    let sender = match public_key {
        "" => parse_address(owner_hex).expect("invalid owner"),
        key => chainlab::shared::load_owner(key).expect("invalid signer public key"),
    };
    let tx = params.build(sender, call);
    println!("timestamp_ms={}", tx.json["raw_data"]["timestamp"]);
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
