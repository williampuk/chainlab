use chainlab::tron::{Address, Call, Method, Transaction, owner, parse_address};
use secp256k1::{Secp256k1, rand};

// Paste Shasta's full blockID here (64 hex digits, without 0x).
// This saved block and timestamp are historical, so the example stays offline.
// Keep both values fixed between printing a digest and testing its signature.
const BLOCK_ID_HEX: &str = "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565";
const TIMESTAMP_MS: i64 = 1_797_221_454_000; // Set to 0 for the current time.
const LIFETIME_MS: i64 = 60_000; // Milliseconds until expiration.
const FEE_LIMIT_SUN: i64 = 100_000_000; // Only used for contract calls.

fn fixture_transaction(sender: Address, call: Call) -> Transaction {
    // Decode the explorer's hex text into the 32 bytes build_shasta expects.
    let mut block_id = [0_u8; 32];
    hex::decode_to_slice(BLOCK_ID_HEX, &mut block_id)
        .expect("BLOCK_ID_HEX must contain exactly 64 hex digits without 0x");
    // Read the clock once so all builds in this run share a timestamp.
    static START_MS: std::sync::LazyLock<i64> = std::sync::LazyLock::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    });
    let now = if TIMESTAMP_MS == 0 {
        *START_MS
    } else {
        TIMESTAMP_MS
    };
    Transaction::build_shasta_with_lifetime(sender, call, block_id, now, LIFETIME_MS, FEE_LIMIT_SUN)
        .expect("invalid Shasta transaction fixture")
}

fn address(last: u8) -> Address {
    let mut a = [0; 20];
    a[19] = last;
    a
}

// Replace these placeholders with T... Base58Check or 41-prefixed hex. Amounts are in base units.
const TRC20_CONTRACT: &str = "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg";
const RECIPIENT_ADDRESS: &str = "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH";

fn cases() -> [Call; 5] {
    let token_call = Call {
        method: Method::Transfer,
        token: parse_address(TRC20_CONTRACT).expect("invalid TRC20_CONTRACT"),
        to: parse_address(RECIPIENT_ADDRESS).expect("invalid RECIPIENT_ADDRESS"),
        amount: 50,
    };
    [
        Call {
            method: Method::Native,
            amount: 1_000_000,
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
    ]
}

#[test]
fn transactions() {
    // Generate an ephemeral owner. Never print the private key.
    let (key, public) = Secp256k1::new().generate_keypair(&mut rand::rng());
    let sender = owner(&public);
    for call in cases() {
        let tx = fixture_transaction(sender, call);
        let signed = tx.sign(&key).unwrap();
        println!(
            "hash={}\n{}\nbytes={}",
            hex::encode(tx.hash),
            signed.json,
            hex::encode(signed.bytes)
        );
        let mut sig = hex::decode(signed.json["signature"][0].as_str().unwrap()).unwrap();
        assert_eq!(signed.hash, tx.hash);
        assert!(tx.verify(&sig));
        let changed = fixture_transaction(
            sender,
            Call {
                amount: call.amount + 1,
                ..call
            },
        );
        let wrong = fixture_transaction(address(9), call);
        assert!(!changed.verify(&sig));
        assert!(!wrong.verify(&sig));
        assert!(!tx.verify(&sig[..64]));
        sig[64] ^= 1;
        assert!(!tx.verify(&sig));
    }
}

#[test]
fn vectors() {
    // Keep the original synthetic block here so editing BLOCK_ID_HEX leaves these hashes stable.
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
        amount: 50,
    };
    let fixed = [
        Call {
            method: Method::Native,
            amount: 1_000_000,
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
    use sha2::{Digest, Sha256};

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
            amount: 50,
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
    let case_index = 0; // 0 native, 1 token transfer, 2 approve
    // Fallback when public_key is empty.
    let owner_hex = "0000000000000000000000000000000000000001";
    let signature_hex = std::env::var("TRON_SIGNATURE").unwrap_or_default(); // R || S || recovery ID
    let sender = match public_key {
        "" => parse_address(owner_hex).expect("invalid owner"),
        key => chainlab::shared::load_owner(key).expect("invalid signer public key"),
    };
    let tx = fixture_transaction(sender, cases()[case_index]);
    println!("TIMESTAMP_MS={}", tx.json["raw_data"]["timestamp"]);
    println!("owner={} unsigned={}", hex::encode(sender), tx.json);
    println!("sign this digest once: {}", hex::encode(tx.hash));
    if signature_hex.is_empty() {
        return;
    }
    let signed = tx
        .with_signature(&hex::decode(signature_hex).unwrap())
        .expect("invalid signature");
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
                amount: 50,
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
