use super::{Result, broadcast::Network};
use chainlab::shared::{Address, Call};
use secp256k1::{Secp256k1, SecretKey};
use serde_json::Value;

// Public test keys shared with the Go examples. Never fund these accounts.
pub const ALICE: &str = "2ce9bb8919b0f040643aa3d7e8aae1408c71c51c6fe0b31e042da696e2e9be8b";
pub const BOB: &str = "59637a347d5705c6b6ee3691e8eb3847cbda091172c81b90f44d88f36bbe7236";

pub struct AccountCase<P> {
    pub name: &'static str,
    pub signer: Signer,
    pub payload: Payload<P>,
    pub signature: Signature,
    pub broadcast: bool,
}

pub enum Payload<P> {
    Build { call: Call, params: P },
    Raw(&'static str),
}

pub enum Signer {
    External {
        public_key: &'static str,
        owner: &'static str,
    },
    Fixture(&'static str),
}

impl Signer {
    pub fn resolve(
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

pub enum Signature {
    None,
    Env(&'static str, &'static str),
    SignWithFixture,
    Hex(String),
    Der(String),
}

impl Signature {
    pub fn with_embedded(self, embedded: Option<Vec<u8>>) -> Result<Self> {
        match (embedded, self) {
            (None, signature) => Ok(signature),
            (Some(sig), Self::None) => Ok(Self::Hex(hex::encode(sig))),
            (Some(_), _) => Err("signed input already contains a signature".into()),
        }
    }

    pub fn from_env(hex_var: &str, der_var: &str) -> Result<Self> {
        let hex = std::env::var(hex_var).unwrap_or_default();
        let der = std::env::var(der_var).unwrap_or_default();
        Ok(match (hex.is_empty(), der.is_empty()) {
            (true, true) => Self::None,
            (false, true) => Self::Hex(hex),
            (true, false) => Self::Der(der),
            (false, false) => return Err(format!("set only one of {hex_var} or {der_var}").into()),
        })
    }

    pub fn load(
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

pub fn decode_raw(input: &str) -> Result<Vec<u8>> {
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

pub fn print_signed(
    name: &str,
    network: Network,
    json: &Value,
    wire: &[u8],
    broadcast: bool,
    selected: bool,
) -> Result<()> {
    println!(
        "signature_verified=true\nsigned={json}\nbytes={}",
        hex::encode(wire)
    );
    if broadcast {
        if !selected {
            println!("broadcast skipped, select CHAINLAB_CASE={} to submit", name);
            return Ok(());
        }
        let id = json["txID"].as_str().ok_or("missing transaction ID")?;
        network.submit(wire, id)?;
        println!("broadcast_accepted=true txID={id}");
    }
    Ok(())
}

pub fn print_input(owner: Address, json: &Value, raw: &str, algorithm: &str, hash: [u8; 32]) {
    println!(
        "owner={} unsigned={json}\nraw_to_sign_hex={raw}\nhash_algorithm={algorithm}\nhash={}",
        hex::encode(owner),
        hex::encode(hash)
    );
}
