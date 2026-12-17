use base64::{Engine, engine::general_purpose::STANDARD};
use chainlab::shared::{load_owner, load_signature};

// Independent high-S signatures for the public secp256k1 test key with scalar 1.
// ETH has a DER sign-padding byte on R. TRON has a 31-byte R.
#[test]
fn external_signature_formats() {
    let owner =
        load_owner("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
    for (digest, der, compact) in [
        (
            "2d528347e833165d42d61f2772aad8c80e7dfe046e3d074465b8a74e5421a3b0",
            "MEYCIQDBxxYL7oGYydQYd16rz8JXf9KpjTBX1apdg37oamtK3QIhANBs4zBEgiQ1VN07E2IQI/pVrYosVDHdRbR3nL5+66px",
            "c1c7160bee8198c9d418775eabcfc2577fd2a98d3057d5aa5d837ee86a6b4add2f931ccfbb7ddbcaab22c4ec9defdc04650152ba5b16c2f60b5ac1ce514a96d000",
        ),
        (
            "1ed26172cb0112c8bb148e14f9ad0cb90d93c5988933046e3f710122406373ca",
            "MEQCHwYgqXa6di5Wd7YFK8V1ZlFl0rxUit0GOpKtLYlC5rQCIQDKdh6d8PcPW5iq/bqi1C1SwTdE8HX56zvrAiCVay4FgA==",
            "000620a976ba762e5677b6052bc575665165d2bc548add063a92ad2d8942e6b43589e1620f08f0a4675502455d2bd2abf97797f6394eb4ffd4d03df765083bc101",
        ),
    ] {
        let mut hash: [u8; 32] = hex::decode(digest).unwrap().try_into().unwrap();
        let encoded = hex::encode(STANDARD.decode(der).unwrap());
        for input in [
            der,
            der.trim_end_matches('='),
            &encoded,
            &format!("0x{encoded}"),
        ] {
            let sig = load_signature(owner, hash, "", input).unwrap();
            assert_eq!(hex::encode(sig), compact);
        }
        let sig = load_signature(owner, hash, compact, "").unwrap();
        assert_eq!(hex::encode(sig), compact);
        for bad in [
            "",
            "ME!",
            "3006020100020100",
            &format!("{encoded}00"),
            &encoded[..encoded.len() - 2],
        ] {
            assert!(load_signature(owner, hash, "", bad).is_err());
        }
        assert!(load_signature(owner, hash, compact, der).is_err());
        assert!(load_signature([0; 20], hash, "", der).is_err());
        hash[0] ^= 1;
        assert!(load_signature(owner, hash, "", der).is_err());
    }
}
