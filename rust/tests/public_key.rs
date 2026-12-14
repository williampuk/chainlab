use chainlab::shared::load_owner;

#[test]
fn signer_owner() {
    let x = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let y = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    let der = format!("3056301006072a8648ce3d020106052b8104000a03420004{x}{y}");
    let b64 = "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEeb5mfvncu6xVoGKVzocLBwKb/NstzijZWfKBWxb4F5hIOtp3JqPEZV2k+/wOEQio/Re0SKaFVBmcR9CP+xDUuA==";
    for input in [
        b64.to_owned(),
        format!("{}\n{}", &b64[..40], &b64[40..b64.len() - 2]),
        der.clone(),
        format!("0x02{x}"),
        format!("04{x}{y}"),
        format!("3036301006072a8648ce3d020106052b8104000a03220002{x}"),
    ] {
        assert_eq!(
            hex::encode(load_owner(&input).unwrap()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }
    for bad in [
        der.replace("000a03", "000b03"),
        format!("{der}00"),
        format!("02{}", &x[..62]),
        format!("04{x}{x}"),
        "zz".into(),
        "MFY!".into(),
        "MA==".into(),
    ] {
        assert!(load_owner(&bad).is_err());
    }
}
