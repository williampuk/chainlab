use super::{
    NamedCase, Result, run_cases,
    signing::{ALICE, BOB, Signature, decode_raw},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::{Address, Network, consensus::serialize};
use chainlab::{
    btc::{self, Call, Input, Output, Params, Transaction},
    shared,
};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

// Fake outpoints. Enter all amounts in satoshis, including change and fee.
// lock_time is a block height or Unix seconds (0 disables it). Sequence is per input.
#[test]
fn transactions() -> Result<()> {
    run_cases(vec![
        Case {
            name: "btc-p2wpkh",
            network: Network::Testnet4,
            payload: Payload::Build {
                lock_time: 0,
                fee_sat: 1_000,
                call: Call {
                    inputs: vec![Input {
                        txid: "1111111111111111111111111111111111111111111111111111111111111111",
                        vout: 0,
                        owner: "tb1qnsgsezkjhcrvjn559e0rams0gjcqy7nm8lzs9n",
                        value_sat: 100_000,
                        sequence: 0xfffffffd,
                        redeem_script: None,
                    }],
                    outputs: vec![
                        Output {
                            to: "tb1qj9dhdsvq79fgunjulm6ulpq62jczdgga5rtrvz",
                            value_sat: 70_000,
                        },
                        Output {
                            to: "tb1qnsgsezkjhcrvjn559e0rams0gjcqy7nm8lzs9n",
                            value_sat: 29_000,
                        }, // change
                    ],
                },
            },
            signers: vec![(
                Key::External("02b26e266f604d12933b766326b58ae19790e778543af44f121b843cdffa392d07"),
                Signature::Env("BTC_SIGNATURE", "BTC_SIGNATURE_DER"),
            )],
            broadcast: false,
        },
        Case {
            name: "btc-p2sh-p2wpkh",
            network: Network::Testnet4,
            payload: Payload::Build {
                lock_time: 0,
                fee_sat: 1_000,
                call: Call {
                    inputs: vec![Input {
                        txid: "2222222222222222222222222222222222222222222222222222222222222222",
                        vout: 1,
                        owner: "2N15GtHG1UocWPjb9oqwTpa92G3QBLTLQj9",
                        value_sat: 100_000,
                        sequence: 0xfffffffd,
                        redeem_script: None, // derived from this input's key below
                    }],
                    outputs: vec![
                        Output {
                            to: "tb1qnsgsezkjhcrvjn559e0rams0gjcqy7nm8lzs9n",
                            value_sat: 70_000,
                        },
                        Output {
                            to: "2N15GtHG1UocWPjb9oqwTpa92G3QBLTLQj9",
                            value_sat: 29_000,
                        }, // change
                    ],
                },
            },
            signers: vec![(Key::Fixture(BOB), Signature::SignWithFixture)],
            broadcast: false,
        },
    ])
}

// Paste a Base64 or hex PSBT. Leave signers empty to inspect any input count.
#[test]
fn raw_transactions() -> Result<()> {
    run_cases(vec![
        Case {
            name: "raw-btc-p2wpkh",
            network: Network::Testnet4,
            payload: Payload::Raw(
                "cHNidP8BAHECAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD9////AnARAQAAAAAAFgAUkVt2wYDxUo5OXP71z4QaVLAmoR1IcQAAAAAAABYAFJwRDIrSvgbJTpQuXj7uD0SwAnp7AAAAAAABAR+ghgEAAAAAABYAFJwRDIrSvgbJTpQuXj7uD0SwAnp7AQMEAQAAAAAAAA==",
            ),
            signers: vec![(Key::Fixture(ALICE), Signature::SignWithFixture)],
            broadcast: false,
        },
        Case {
            name: "raw-btc-p2sh-p2wpkh",
            network: Network::Testnet4,
            payload: Payload::Raw(
                "cHNidP8BAHICAAAAASIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAQAAAAD9////AnARAQAAAAAAFgAUkVt2wYDxUo5OXP71z4QaVLAmoR1IcQAAAAAAABepFFXfQ7hVloTMccIdjIhZWeqxpHp2hwAAAAAAAQEgoIYBAAAAAAAXqRRV30O4VZaEzHHCHYyIWVnqsaR6docBAwQBAAAAAQQWABSRW3bBgPFSjk5c/vXPhBpUsCahHQAAAA==",
            ),
            signers: vec![(
                Key::External("0240ea214394247e2af232064c80636ca0f75d4b2e7b0d8c68261bc12f9bde861a"),
                Signature::None,
            )],
            broadcast: false,
        },
    ])
}

struct Case {
    name: &'static str,
    network: Network,
    payload: Payload,
    signers: Vec<(Key, Signature)>, // In input order. Use (Key::External(""), Signature::None) to skip one.
    broadcast: bool,
}
enum Payload {
    Build {
        call: Call<'static>,
        lock_time: u32,
        fee_sat: u64,
    },
    Raw(&'static str),
}
enum Key {
    External(&'static str),
    Fixture(&'static str),
}
impl Key {
    fn resolve(&self) -> Result<(Option<PublicKey>, Option<SecretKey>)> {
        Ok(match self {
            Self::External("") => (None, None),
            Self::External(s) => (Some(shared::load_public_key(s)?), None),
            Self::Fixture(s) => {
                let key: SecretKey = s.parse()?;
                (Some(key.public_key(&Secp256k1::new())), Some(key))
            }
        })
    }
}

impl NamedCase for Case {
    fn name(&self) -> &'static str {
        self.name
    }

    fn run(mut self, selected: bool) -> Result<()> {
        let network = self.network;
        let mut tx = match self.payload {
            Payload::Raw(raw) => Transaction::decode(&decode_raw(raw)?)?,
            Payload::Build {
                mut call,
                lock_time,
                fee_sat,
            } => {
                for (input, (signer, _)) in call.inputs.iter_mut().zip(&self.signers) {
                    if input.redeem_script.is_none()
                        && let Some(key) = signer.resolve()?.0
                    {
                        let (nested, redeem) = btc::owner(&key, true, network);
                        if input.owner == nested.to_string() {
                            input.redeem_script = redeem
                        }
                    }
                }
                Transaction::build(
                    call,
                    Params {
                        network,
                        lock_time,
                        fee_sat,
                    },
                )?
            }
        };
        if self.signers.is_empty() {
            self.signers
                .resize_with(tx.inputs().len(), || (Key::External(""), Signature::None))
        }
        if self.signers.len() != tx.inputs().len() {
            return Err("supply one signer entry per input".into());
        }
        let unsigned = tx.unsigned_tx();
        println!(
            "psbt={}\nversion={} lock_time={} fee_sat={}",
            STANDARD.encode(tx.bytes()),
            unsigned.version.0,
            unsigned.lock_time.to_consensus_u32(),
            tx.fee_sat()
        );
        for (i, out) in unsigned.output.iter().enumerate() {
            let addr = Address::from_script(&out.script_pubkey, network)
                .map(|a| a.to_string())
                .unwrap_or_default();
            println!(
                "output={i} address={addr} value_sat={} script={}",
                out.value.to_sat(),
                out.script_pubkey.to_hex_string()
            );
        }
        for (i, (signer, signature)) in self.signers.into_iter().enumerate() {
            let input = &tx.inputs()[i];
            let prev = &tx.unsigned_tx().input[i];
            println!(
                "input={i} outpoint={} owner={} value_sat={} sequence={} nested={}\nraw_to_sign_hex={}\nhash_algorithm=SHA-256d\nsingle_sha256_signer_input_hex={}\nhash={}",
                prev.previous_output,
                input.owner(network),
                input.value_sat,
                prev.sequence.0,
                input.nested,
                hex::encode(&input.raw),
                hex::encode(Sha256::digest(&input.raw)),
                hex::encode(input.hash)
            );
            let (public, key) = signer.resolve()?;
            if let Some(k) = public
                && !input.matches(&k)
            {
                return Err(format!("wrong signer for input {i}").into());
            }
            let signature = match signature {
                Signature::Env(h, d) => Signature::from_env(h, d)?,
                s => s,
            };
            match signature {
                Signature::None if !input.signed => continue,
                Signature::None => (),
                _ if input.signed => return Err("input already signed".into()),
                Signature::SignWithFixture => tx = tx.sign(i, &key.ok_or("select a fixture")?)?,
                s => {
                    let (hex, der) = match s {
                        Signature::Hex(h) => (h, String::new()),
                        Signature::Der(d) => (String::new(), d),
                        _ => return Err("expected DER or recoverable signature".into()),
                    };
                    let (public, compact) =
                        shared::load_signature_for(input.hash, &hex, &der, |k| input.matches(k))?;
                    let der =
                        secp256k1::ecdsa::Signature::from_compact(&compact[..64])?.serialize_der();
                    tx = tx.with_signature(i, &public, &der)?;
                }
            }
            println!("input={i} signature_verified=true");
        }
        println!(
            "bytes={}\nresult_psbt={}",
            hex::encode(tx.bytes()),
            STANDARD.encode(tx.bytes())
        );
        if tx.inputs().iter().all(|i| i.signed) {
            let wire = tx.extract()?;
            let id = wire.compute_txid();
            let encoded = hex::encode(serialize(&wire));
            println!("txID={id} wire_hex={encoded}");
            if self.broadcast && selected {
                if network != Network::Testnet4 {
                    return Err("BTC submission only supports testnet4".into());
                }
                let mut response = ureq::post("https://mempool.space/testnet4/api/tx")
                    .config()
                    .timeout_global(Some(std::time::Duration::from_secs(15)))
                    .max_redirects(0)
                    .build()
                    .send(encoded.as_str())?;
                if !response.status().is_success()
                    || response.body_mut().read_to_string()?.trim() != id.to_string()
                {
                    return Err("node did not confirm Bitcoin transaction ID".into());
                }
                println!("broadcast_accepted=true txID={id}");
            }
        }
        Ok(())
    }
}
