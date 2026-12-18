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
    eth,
    shared::{Call, Method},
};

// Copy a row and give it a unique name. CHAINLAB_CASE selects one row.
// External public_key accepts Base64, hex or @file (DER SPKI or SEC1).
// Leave public_key empty to use owner. Use Signature::None for a preview,
// Signature::Der("...".into()) or Signature::Hex("...".into()) to verify.
// Broadcasting requires both broadcast: true and an exact CHAINLAB_CASE.
#[test]
fn transactions() -> Result<()> {
    run_cases(vec![
        Case {
            name: "eth-native",
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::Env("ETH_SIGNATURE", "ETH_SIGNATURE_DER"),
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::Native,
                    token: [0; 20],
                    to: eth::parse_address("0x0000000000000000000000000000000000000002")
                        .expect("invalid recipient"),
                    amount: U256::from(1_000_000_000_000_000_000u64), // 1 ETH in wei
                },
                params: eth::Params {
                    nonce: 9,
                    gas_price: 20_000_000_000, // wei per gas
                    gas_limit: 21_000,
                },
            },
        },
        Case {
            name: "eth-transfer",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::Transfer,
                    token: eth::parse_address("0x0000000000000000000000000000000000000003")
                        .expect("invalid contract"),
                    to: eth::parse_address("0x0000000000000000000000000000000000000002")
                        .expect("invalid recipient"),
                    amount: "50".parse().expect("token base units"),
                },
                params: eth::Params {
                    nonce: 9,
                    gas_price: 20_000_000_000, // wei per gas
                    gas_limit: 100_000,
                },
            },
        },
        Case {
            name: "eth-approve",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::Approve,
                    token: eth::parse_address("0x0000000000000000000000000000000000000003")
                        .expect("invalid contract"),
                    to: eth::parse_address("0x0000000000000000000000000000000000000002")
                        .expect("invalid spender"),
                    amount: "50".parse().expect("token base units"),
                },
                params: eth::Params {
                    nonce: 9,
                    gas_price: 20_000_000_000, // wei per gas
                    gas_limit: 100_000,
                },
            },
        },
        Case {
            name: "eth-transferFrom",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::TransferFrom(
                        eth::parse_address("0x0000000000000000000000000000000000000004")
                            .expect("invalid source"),
                    ),
                    token: eth::parse_address("0x0000000000000000000000000000000000000003")
                        .expect("invalid contract"),
                    to: eth::parse_address("0x0000000000000000000000000000000000000002")
                        .expect("invalid recipient"),
                    amount: "50".parse().expect("token base units"),
                },
                params: eth::Params {
                    nonce: 9,
                    gas_price: 20_000_000_000, // wei per gas
                    gas_limit: 100_000,
                },
            },
        },
        Case {
            name: "eth-approveFrom",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
            payload: Payload::Build {
                call: Call {
                    method: Method::ApproveFrom(
                        eth::parse_address("0x0000000000000000000000000000000000000004")
                            .expect("invalid source"),
                    ),
                    token: eth::parse_address("0x0000000000000000000000000000000000000003")
                        .expect("invalid contract"),
                    to: eth::parse_address("0x0000000000000000000000000000000000000002")
                        .expect("invalid spender"),
                    amount: "50".parse().expect("token base units"),
                },
                params: eth::Params {
                    nonce: 9,
                    gas_price: 20_000_000_000, // wei per gas
                    gas_limit: 100_000,
                },
            },
        },
    ])
}

// Paste raw_to_sign_hex or bytes in hex (optional 0x) or standard Base64.
// Leave Signature::None for signed bytes. All signer and signature options
// from transactions() are available for unsigned input.
#[test]
fn raw_transactions() -> Result<()> {
    run_cases(vec![
        Case {
            name: "raw-eth-native",
            payload: Payload::Raw(
                "0xef098504a817c800825208940000000000000000000000000000000000000002880de0b6b3a76400008083aa36a78080",
            ),
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::None,
            broadcast: false,
        },
        Case {
            name: "raw-eth-transfer",
            payload: Payload::Raw(
                "+G0JhQSoF8gAgwGGoJQAAAAAAAAAAAAAAAAAAAAAAAAAA4C4RKkFnLsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAyg6o2p4CA",
            ),
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
        },
    ])
}

type Case = AccountCase<eth::Params>;

impl NamedCase for Case {
    fn name(&self) -> &'static str {
        self.name
    }

    fn run(self, selected: bool) -> Result<()> {
        let (owner, key) = self.signer.resolve(eth::parse_address)?;
        let (tx, signature) = match self.payload {
            Payload::Raw(raw) => {
                let (tx, embedded) = eth::Transaction::decode_sepolia(owner, &decode_raw(raw)?)?;
                (tx, self.signature.with_embedded(embedded)?)
            }
            Payload::Build { call, params } => {
                let tx = eth::Transaction::build_sepolia(owner, call, params)?;
                (tx, self.signature)
            }
        };
        if alloy_primitives::keccak256(&tx.bytes).0 != tx.hash {
            return Err("EIP-155 payload does not match digest".into());
        }
        print_input(
            owner,
            &tx.json,
            &hex::encode(&tx.bytes),
            "Keccak-256",
            tx.hash,
        );
        let Some(sig) = signature.load(owner, key, tx.hash)? else {
            return Ok(());
        };
        let signed = tx.with_signature(&sig)?;
        print_signed(
            self.name,
            Network::Sepolia,
            &signed.json,
            &signed.bytes,
            self.broadcast,
            selected,
        )
    }
}
