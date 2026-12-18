use super::{
    NamedCase, Result,
    broadcast::Network,
    run_cases,
    signing::{
        ALICE, AccountCase, BOB, Payload, Signature, Signer, decode_raw, print_input, print_signed,
    },
};
use alloy_primitives::U256;
use chainlab::{
    shared::{Call, Method},
    tron,
};
use sha2::{Digest, Sha256};

// Copy a row and give it a unique name. CHAINLAB_CASE selects one row.
// External public_key accepts Base64, hex or @file (DER SPKI or SEC1).
// Leave public_key empty to use owner. Use Signature::None for a preview,
// Signature::Der("...".into()) or Signature::Hex("...".into()) to verify.
// Broadcasting requires both broadcast: true and an exact CHAINLAB_CASE.
#[test]
fn transactions() -> Result<()> {
    run_cases(vec![
        Case {
            name: "tron-native",
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::Env("TRON_SIGNATURE", "TRON_SIGNATURE_DER"),
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::Native,
                    token: [0; 20],
                    to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                        .expect("invalid recipient"),
                    amount: U256::from(1_000_000), // 1 TRX in sun
                },
                params: ShastaParams {
                    block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                    timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                    lifetime_ms: 60_000,             // ms until expiration
                    fee_limit_sun: 0,
                },
            },
        },
        Case {
            name: "tron-transfer",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::Transfer,
                    token: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                        .expect("invalid contract"),
                    to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                        .expect("invalid recipient"),
                    amount: "50".parse().expect("token base units"),
                },
                params: ShastaParams {
                    block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                    timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                    lifetime_ms: 60_000,             // ms until expiration
                    fee_limit_sun: 100_000_000,
                },
            },
        },
        Case {
            name: "tron-approve",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::Approve,
                    token: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                        .expect("invalid contract"),
                    to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                        .expect("invalid spender"),
                    amount: "50".parse().expect("token base units"),
                },
                params: ShastaParams {
                    block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                    timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                    lifetime_ms: 60_000,             // ms until expiration
                    fee_limit_sun: 100_000_000,
                },
            },
        },
        Case {
            name: "tron-transferFrom",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::TransferFrom(
                        tron::parse_address("410000000000000000000000000000000000000004")
                            .expect("invalid source"),
                    ),
                    token: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                        .expect("invalid contract"),
                    to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                        .expect("invalid recipient"),
                    amount: "50".parse().expect("token base units"),
                },
                params: ShastaParams {
                    block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                    timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                    lifetime_ms: 60_000,             // ms until expiration
                    fee_limit_sun: 100_000_000,
                },
            },
        },
        Case {
            name: "tron-approveFrom",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::ApproveFrom(
                        tron::parse_address("410000000000000000000000000000000000000004")
                            .expect("invalid source"),
                    ),
                    token: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                        .expect("invalid contract"),
                    to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                        .expect("invalid spender"),
                    amount: "50".parse().expect("token base units"),
                },
                params: ShastaParams {
                    block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                    timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                    lifetime_ms: 60_000,             // ms until expiration
                    fee_limit_sun: 100_000_000,
                },
            },
        },
    ])
}

// Paste raw_to_sign_hex or bytes in hex (optional 0x) or standard Base64.
// TRON also accepts an unsigned envelope and keeps the original expiration.
// Leave Signature::None for signed bytes. All signer and signature options
// from transactions() are available for unsigned input.
#[test]
fn raw_transactions() -> Result<()> {
    run_cases(vec![
        Case {
            name: "raw-tron-native",
            payload: Payload::Raw(
                "CgK/8iIIMfLmHQBM7U1AkPb/lac0WmcIARJjCi10eXBlLmdvb2dsZWFwaXMuY29tL3Byb3RvY29sLlRyYW5zZmVyQ29udHJhY3QSMgoVQQAAAAAAAAAAAAAAAAAAAAAAAAABEhVBAAAAAAAAAAAAAAAAAAAAAAAAAAIYwIQ9cLCh/JWnNA==",
            ),
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::None,
            broadcast: false,
        },
        Case {
            name: "raw-tron-transfer",
            payload: Payload::Raw(
                "0a02bff2220831f2e61d004ced4d4090f6ff95a7345aae01081f12a9010a31747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e54726967676572536d617274436f6e747261637412740a15412bb61520d97171dfa6f002026ac2261612cb773a12154100000000000000000000000000000000000000032244a9059cbb0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000003270b0a1fc95a734900180c2d72f",
            ),
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
        },
    ])
}

struct ShastaParams {
    block_id_hex: &'static str,
    timestamp_ms: i64,
    lifetime_ms: i64,
    fee_limit_sun: i64,
}

type Case = AccountCase<ShastaParams>;

impl NamedCase for Case {
    fn name(&self) -> &'static str {
        self.name
    }

    fn run(self, selected: bool) -> Result<()> {
        let (owner, key) = self.signer.resolve(tron::parse_address)?;
        let (tx, signature) = match self.payload {
            Payload::Raw(raw) => {
                let (tx, embedded) = tron::Transaction::decode(owner, &decode_raw(raw)?)?;
                (tx, self.signature.with_embedded(embedded)?)
            }
            Payload::Build { call, params } => {
                let ShastaParams {
                    block_id_hex,
                    mut timestamp_ms,
                    lifetime_ms,
                    fee_limit_sun,
                } = params;
                let mut block_id = [0; 32];
                hex::decode_to_slice(block_id_hex, &mut block_id)?;
                if timestamp_ms == 0 {
                    timestamp_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_millis() as i64;
                }
                let tx = tron::Transaction::build_shasta_with_lifetime(
                    owner,
                    call,
                    block_id,
                    timestamp_ms,
                    lifetime_ms,
                    fee_limit_sun,
                )?;

                (tx, self.signature)
            }
        };
        // Only the serialized inner raw_data is hashed.
        let raw_hex = tx.json["raw_data_hex"]
            .as_str()
            .ok_or("missing raw_data_hex")?;
        if Sha256::digest(hex::decode(raw_hex)?)[..] != tx.hash {
            return Err("TRON raw_data does not match digest".into());
        }
        println!(
            "timestamp_ms={}\nexpiration_ms={}",
            tx.json["raw_data"]["timestamp"], tx.json["raw_data"]["expiration"]
        );
        print_input(owner, &tx.json, raw_hex, "SHA-256", tx.hash);
        let Some(sig) = signature.load(owner, key, tx.hash)? else {
            return Ok(());
        };
        let signed = tx.with_signature(&sig)?;
        print_signed(
            self.name,
            Network::Shasta,
            &signed.json,
            &signed.bytes,
            self.broadcast,
            selected,
        )
    }
}
