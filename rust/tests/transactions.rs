use alloy_primitives::U256;
use chainlab::{
    eth,
    shared::{Address, Call, Method},
    tron,
};
use secp256k1::{Secp256k1, SecretKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[path = "transactions/broadcast.rs"]
mod broadcast;
#[path = "transactions/btc.rs"]
mod btc;
#[path = "transactions/decode.rs"]
mod decode;
use broadcast::Network;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// Copy a row and give it a unique name. CHAINLAB_CASE selects one row.
// External public_key accepts Base64, hex or @file (DER SPKI or SEC1).
// Leave public_key empty to use owner. Use Signature::None for a preview,
// Signature::Der("...".into()) or Signature::Hex("...".into()) to verify.
// Broadcasting requires both broadcast: true and an exact CHAINLAB_CASE.
#[test]
fn transactions() -> Result<()> {
    let cases = [
        Case {
            name: "eth-native",
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::Env("ETH_SIGNATURE", "ETH_SIGNATURE_DER"),
            broadcast: false,
            call: Call {
                method: Method::Native,
                token: [0; 20],
                to: eth::parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid recipient"),
                amount: U256::from(1_000_000_000_000_000_000u64), // 1 ETH in wei
            },
            params: Params::Sepolia(eth::Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 21_000,
            }),
        },
        Case {
            name: "eth-transfer",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
            call: Call {
                method: Method::Transfer,
                token: eth::parse_address("0x0000000000000000000000000000000000000003")
                    .expect("invalid contract"),
                to: eth::parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid recipient"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params::Sepolia(eth::Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            }),
        },
        Case {
            name: "eth-approve",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
            call: Call {
                method: Method::Approve,
                token: eth::parse_address("0x0000000000000000000000000000000000000003")
                    .expect("invalid contract"),
                to: eth::parse_address("0x0000000000000000000000000000000000000002")
                    .expect("invalid spender"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params::Sepolia(eth::Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            }),
        },
        Case {
            name: "eth-transferFrom",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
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
            params: Params::Sepolia(eth::Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            }),
        },
        Case {
            name: "eth-approveFrom",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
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
            params: Params::Sepolia(eth::Params {
                nonce: 9,
                gas_price: 20_000_000_000, // wei per gas
                gas_limit: 100_000,
            }),
        },
        Case {
            name: "tron-native",
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::Env("TRON_SIGNATURE", "TRON_SIGNATURE_DER"),
            broadcast: false,
            call: Call {
                method: Method::Native,
                token: [0; 20],
                to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                    .expect("invalid recipient"),
                amount: U256::from(1_000_000), // 1 TRX in sun
            },
            params: Params::Shasta {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 0,
            },
        },
        Case {
            name: "tron-transfer",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
            call: Call {
                method: Method::Transfer,
                token: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                    .expect("invalid contract"),
                to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                    .expect("invalid recipient"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params::Shasta {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
        Case {
            name: "tron-approve",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
            call: Call {
                method: Method::Approve,
                token: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg")
                    .expect("invalid contract"),
                to: tron::parse_address("T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH")
                    .expect("invalid spender"),
                amount: "50".parse().expect("token base units"),
            },
            params: Params::Shasta {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
        Case {
            name: "tron-transferFrom",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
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
            params: Params::Shasta {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
        Case {
            name: "tron-approveFrom",
            signer: Signer::Fixture(BOB),
            signature: Signature::SignWithFixture,
            broadcast: false,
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
            params: Params::Shasta {
                block_id_hex: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
                timestamp_ms: 1_797_221_454_000, // Unix ms, 0 for now
                lifetime_ms: 60_000,             // ms until expiration
                fee_limit_sun: 100_000_000,
            },
        },
    ];
    run_cases(cases, btc::cases(), |c| c.name, Case::run)
}

// Paste raw_to_sign_hex or bytes in hex (optional 0x) or standard Base64.
// TRON also accepts an unsigned envelope and keeps the original expiration.
// Leave Signature::None for signed bytes. All signer and signature options
// from transactions() are available for unsigned input.
#[test]
fn raw_transactions() -> Result<()> {
    let cases = [
        RawCase {
            name: "raw-eth-native",
            network: Network::Sepolia,
            raw: "0xef098504a817c800825208940000000000000000000000000000000000000002880de0b6b3a76400008083aa36a78080",
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::None,
            broadcast: false,
        },
        RawCase {
            name: "raw-eth-transfer",
            network: Network::Sepolia,
            raw: "+G0JhQSoF8gAgwGGoJQAAAAAAAAAAAAAAAAAAAAAAAAAA4C4RKkFnLsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAyg6o2p4CA",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
        },
        RawCase {
            name: "raw-tron-native",
            network: Network::Shasta,
            raw: "CgK/8iIIMfLmHQBM7U1AkPb/lac0WmcIARJjCi10eXBlLmdvb2dsZWFwaXMuY29tL3Byb3RvY29sLlRyYW5zZmVyQ29udHJhY3QSMgoVQQAAAAAAAAAAAAAAAAAAAAAAAAABEhVBAAAAAAAAAAAAAAAAAAAAAAAAAAIYwIQ9cLCh/JWnNA==",
            signer: Signer::External {
                public_key: "",
                owner: "0000000000000000000000000000000000000001",
            },
            signature: Signature::None,
            broadcast: false,
        },
        RawCase {
            name: "raw-tron-transfer",
            network: Network::Shasta,
            raw: "0a02bff2220831f2e61d004ced4d4090f6ff95a7345aae01081f12a9010a31747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e54726967676572536d617274436f6e747261637412740a15412bb61520d97171dfa6f002026ac2261612cb773a12154100000000000000000000000000000000000000032244a9059cbb0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000003270b0a1fc95a734900180c2d72f",
            signer: Signer::Fixture(ALICE),
            signature: Signature::SignWithFixture,
            broadcast: false,
        },
    ];
    run_cases(cases, btc::raw_cases(), |c| c.name, RawCase::run)
}

fn run_cases<T, const N: usize>(
    cases: [T; N],
    bitcoin: Vec<btc::Case>,
    name: fn(&T) -> &'static str,
    run: fn(T, bool) -> Result<()>,
) -> Result<()> {
    let selected = std::env::var("CHAINLAB_CASE").unwrap_or_default();
    let mut names = std::collections::HashSet::new();
    for label in cases.iter().map(name).chain(bitcoin.iter().map(|c| c.name)) {
        if label.is_empty() || !names.insert(label) {
            return Err(format!("empty or duplicate case name {label:?}").into());
        }
    }
    if !selected.is_empty() && !names.contains(selected.as_str()) {
        return Err(format!("no transaction matched CHAINLAB_CASE={selected:?}").into());
    }
    for case in cases {
        if !selected.is_empty() && selected != name(&case) {
            continue;
        }
        println!("case={}", name(&case));
        let explicit = selected == name(&case);
        run(case, explicit)?;
    }
    for case in bitcoin {
        if selected.is_empty() || selected == case.name {
            println!("case={}", case.name);
            case.run(!selected.is_empty())?;
        }
    }
    Ok(())
}

// Public test keys shared with the Go examples. Never fund these accounts.
const ALICE: &str = "2ce9bb8919b0f040643aa3d7e8aae1408c71c51c6fe0b31e042da696e2e9be8b";
const BOB: &str = "59637a347d5705c6b6ee3691e8eb3847cbda091172c81b90f44d88f36bbe7236";

struct Case {
    name: &'static str,
    signer: Signer,
    call: Call,
    params: Params,
    signature: Signature,
    broadcast: bool,
}

enum Params {
    Sepolia(eth::Params),
    Shasta {
        block_id_hex: &'static str,
        timestamp_ms: i64,
        lifetime_ms: i64,
        fee_limit_sun: i64,
    },
}

enum Signer {
    External {
        public_key: &'static str,
        owner: &'static str,
    },
    Fixture(&'static str),
}

impl Signer {
    fn resolve(
        self,
        parse: fn(&str) -> std::result::Result<Address, &'static str>,
    ) -> Result<(Address, Option<SecretKey>)> {
        match self {
            Self::External {
                public_key: "",
                owner,
            } => Ok((parse(owner)?, None)),
            Self::External { public_key, .. } => {
                Ok((chainlab::shared::load_owner(public_key)?, None))
            }
            Self::Fixture(fixture) => {
                let key: SecretKey = fixture.parse()?;
                let owner = chainlab::shared::owner(&key.public_key(&Secp256k1::new()));
                Ok((owner, Some(key)))
            }
        }
    }
}

enum Signature {
    None,
    Env(&'static str, &'static str),
    SignWithFixture,
    Hex(String),
    Der(String),
}

impl Signature {
    fn from_env(hex_var: &str, der_var: &str) -> Result<Self> {
        let hex = std::env::var(hex_var).unwrap_or_default();
        let der = std::env::var(der_var).unwrap_or_default();
        Ok(match (hex.is_empty(), der.is_empty()) {
            (true, true) => Self::None,
            (false, true) => Self::Hex(hex),
            (true, false) => Self::Der(der),
            (false, false) => return Err(format!("set only one of {hex_var} or {der_var}").into()),
        })
    }

    fn load(
        self,
        owner: Address,
        key: Option<SecretKey>,
        hash: [u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        use chainlab::shared::{load_signature, sign};
        Ok(Some(match self {
            Self::Env(hex, der) => return Self::from_env(hex, der)?.load(owner, key, hash),
            Self::None => {
                println!("unsigned preview, skipping broadcast");
                return Ok(None);
            }
            Self::SignWithFixture => sign(
                &key.ok_or("SignWithFixture requires a fixture signer")?,
                hash,
            ),
            Self::Hex(s) => load_signature(owner, hash, &s, "")?,
            Self::Der(s) => load_signature(owner, hash, "", &s)?,
        }))
    }
}

struct RawCase {
    name: &'static str,
    network: Network,
    raw: &'static str,
    signer: Signer,
    signature: Signature,
    broadcast: bool,
}

fn decode_raw(input: &str) -> Result<Vec<u8>> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    };
    let text = input.split_whitespace().collect::<String>();
    let bytes = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        hex::decode(hex)?
    } else if let Ok(bytes) = hex::decode(&text) {
        bytes
    } else if text.ends_with('=') {
        STANDARD.decode(text)?
    } else {
        STANDARD_NO_PAD.decode(text)?
    };
    if bytes.is_empty() {
        return Err("empty raw transaction".into());
    }
    Ok(bytes)
}

enum Prepared {
    Sepolia(eth::Transaction),
    Shasta(tron::Transaction),
}

impl RawCase {
    fn run(self, selected: bool) -> Result<()> {
        let input = decode_raw(self.raw)?;
        let (owner, key, tx, embedded) = match self.network {
            Network::Sepolia => {
                let (owner, key) = self.signer.resolve(eth::parse_address)?;
                let (tx, sig) = eth::Transaction::decode_sepolia(owner, &input)?;
                (owner, key, Prepared::Sepolia(tx), sig)
            }
            Network::Shasta => {
                let (owner, key) = self.signer.resolve(tron::parse_address)?;
                let (tx, sig) = tron::Transaction::decode(owner, &input)?;
                (owner, key, Prepared::Shasta(tx), sig)
            }
        };
        let signature = match (embedded, self.signature) {
            (None, signature) => signature,
            (Some(sig), Signature::None) => Signature::Hex(hex::encode(sig)),
            (Some(_), _) => return Err("signed input already contains a signature".into()),
        };
        process(
            self.name,
            owner,
            key,
            tx,
            signature,
            self.broadcast,
            selected,
        )
    }
}

impl Case {
    fn run(self, selected: bool) -> Result<()> {
        let (owner, key, tx) = match self.params {
            Params::Sepolia(p) => {
                let (owner, key) = self.signer.resolve(eth::parse_address)?;
                let tx = eth::Transaction::build_sepolia(owner, self.call, p)?;

                (owner, key, Prepared::Sepolia(tx))
            }
            Params::Shasta {
                block_id_hex,
                mut timestamp_ms,
                lifetime_ms,
                fee_limit_sun,
            } => {
                let (owner, key) = self.signer.resolve(tron::parse_address)?;
                let mut block_id = [0; 32];
                hex::decode_to_slice(block_id_hex, &mut block_id)?;
                if timestamp_ms == 0 {
                    timestamp_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_millis() as i64;
                }
                let tx = tron::Transaction::build_shasta_with_lifetime(
                    owner,
                    self.call,
                    block_id,
                    timestamp_ms,
                    lifetime_ms,
                    fee_limit_sun,
                )?;

                (owner, key, Prepared::Shasta(tx))
            }
        };
        process(
            self.name,
            owner,
            key,
            tx,
            self.signature,
            self.broadcast,
            selected,
        )
    }
}

fn process(
    name: &str,
    owner: Address,
    key: Option<SecretKey>,
    tx: Prepared,
    signature: Signature,
    broadcast: bool,
    selected: bool,
) -> Result<()> {
    let (network, json, wire) = match tx {
        Prepared::Sepolia(tx) => {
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
            (Network::Sepolia, signed.json, signed.bytes)
        }
        Prepared::Shasta(tx) => {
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
            (Network::Shasta, signed.json, signed.bytes)
        }
    };
    println!(
        "signature_verified=true\nsigned={json}\nbytes={}",
        hex::encode(&wire)
    );
    if broadcast {
        if !selected {
            println!("broadcast skipped, select CHAINLAB_CASE={} to submit", name);
            return Ok(());
        }
        let id = json["txID"].as_str().ok_or("missing transaction ID")?;
        network.submit(&wire, id)?;
        println!("broadcast_accepted=true txID={id}");
    }
    Ok(())
}

fn print_input(owner: Address, json: &Value, raw: &str, algorithm: &str, hash: [u8; 32]) {
    println!(
        "owner={} unsigned={json}\nraw_to_sign_hex={raw}\nhash_algorithm={algorithm}\nhash={}",
        hex::encode(owner),
        hex::encode(hash)
    );
}
