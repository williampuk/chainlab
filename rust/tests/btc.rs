use base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::{EcdsaSighashType, Network, ScriptBuf, psbt::Psbt};
use chainlab::{
    btc::{self, Call, Input, Output, Params, Transaction},
    shared,
};
use secp256k1::{Secp256k1, SecretKey};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

// BIP143 native P2WPKH example. The first UTXO is replaced with a nested
// key spend, which does not change the second input's signing digest.
#[test]
fn bip143() -> Result {
    let data=STANDARD.decode("cHNidP8BAKABAAAAAv/394gagJmvppQNQtHn9jYr7DgXHqPt9DNUHbTkrZafAAAAAADu////71HhuATMidGC0nllXDqonoFbGzCf4ofZsrVdV7kOxooBAAAAAP////8CICyyBgAAAAAZdqkUgoCzffN425n2b4XJWng6dqx6bVmIrJCTUQ0AAAAAGXapFDveQtvufk2+aiGy1Qzi8BZ/qoFZiKwRAAAAAAEBIEC+QCUAAAAAF6kUVd9DuFWWhMxxwh2MiFlZ6rGkenaHAQQWABSRW3bBgPFSjk5c/vXPhBpUsCahHQABAR8ARsMjAAAAABYAFB0PFyoOy0iu4b4fJofSljrjP3GhAAAA")?;
    let tx = Transaction::decode(&data)?;
    assert_eq!(
        hex::encode(tx.inputs()[1].hash),
        "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    );
    let pubkey = shared::load_public_key(
        "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357",
    )?;
    let der = hex::decode(
        "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee",
    )?;
    let signed = tx.with_signature(1, &pubkey, &der)?;
    assert!(signed.with_signature(1, &pubkey, &der).is_err());
    assert!(signed.extract().is_err());
    assert!(tx.with_signature(0, &pubkey, &der).is_err());
    let mutations: [fn(&mut Psbt); 7] = [
        |p| p.inputs[0].redeem_script = None,
        |p| p.inputs[0].redeem_script = Some(ScriptBuf::new()),
        |p| p.inputs[1].witness_utxo = None,
        |p| {
            p.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey =
                ScriptBuf::from_bytes(vec![0x51])
        },
        |p| p.inputs[1].sighash_type = Some(EcdsaSighashType::Single.into()),
        |p| p.unsigned_tx.output[0].value += bitcoin::Amount::ONE_SAT,
        |p| p.inputs[1].witness_utxo.as_mut().unwrap().value += bitcoin::Amount::ONE_SAT,
    ];
    for mutate in mutations {
        let mut p = Psbt::deserialize(&signed.bytes())?;
        mutate(&mut p);
        assert!(Transaction::decode(&p.serialize()).is_err());
    }
    Ok(())
}

#[test]
fn mixed_inputs() -> Result {
    let network = Network::Testnet4;
    let params = || Params {
        network,
        lock_time: 900_000,
        fee_sat: 800,
    };
    let keys = [
        SecretKey::from_byte_array([1; 32])?,
        SecretKey::from_byte_array([2; 32])?,
    ];
    let owners = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let (a, r) = btc::owner(&k.public_key(&Secp256k1::new()), i == 1, network);
            (a.to_string(), r)
        })
        .collect::<Vec<_>>();
    let txid = "ab".repeat(32);
    let call = || Call {
        inputs: owners
            .iter()
            .enumerate()
            .map(|(i, (addr, redeem))| Input {
                txid: &txid,
                vout: i as u32,
                sequence: 0xfffffffd,
                value_sat: 50_000,
                owner: addr,
                redeem_script: redeem.clone(),
            })
            .collect(),
        outputs: vec![Output {
            to: "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            value_sat: 99_200,
        }],
    };
    let mut tx = Transaction::build(call(), params())?;
    assert!(tx.sign(0, &keys[1]).is_err());
    for (i, k) in keys.iter().enumerate() {
        let next = tx.sign(i, k)?;
        assert!(!tx.inputs()[i].signed);
        tx = Transaction::decode(&next.bytes())?;
    }
    let wire = tx.extract()?;
    assert_eq!(
        wire.compute_wtxid().to_string(),
        "1ca6d4d0ea955ea0eeb876924074a503fba35d2dc7ab612b6266541773a360bb"
    );
    let mutations: [fn(&mut Call); 5] = [
        |c| c.inputs[0].owner = c.outputs[0].to,
        |c| c.inputs[1].vout = 0,
        |c| c.outputs[0].value_sat -= 1,
        |c| c.outputs[0].value_sat = 100_001,
        |c| c.outputs[0].to = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
    ];
    for mutate in mutations {
        let mut c = call();
        mutate(&mut c);
        assert!(Transaction::build(c, params()).is_err());
    }
    Ok(())
}
