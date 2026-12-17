//! Fixed amount vectors, independent of the editable transaction examples.
use alloy_primitives::U256;
use chainlab::{
    eth,
    shared::{Call, Method},
    tron,
};

#[test]
fn token_amount() {
    for method in [
        Method::Transfer,
        Method::Approve,
        Method::TransferFrom([4; 20]),
        Method::ApproveFrom([4; 20]),
    ] {
        for input in [
            "0",
            "1606938044258990275541962092341162602522202993782792835301426", // 2^200 + 50
            "115792089237316195423570985008687907853269984665640564039457584007913129639935", // 2^256 - 1
        ] {
            let call = Call {
                method,
                token: [3; 20],
                to: [2; 20],
                amount: input.parse().unwrap(),
            };
            let erc = eth::Transaction::build([1; 20], call).unwrap();
            let trc = tron::Transaction::build([1; 20], call).unwrap();
            let data = hex::decode(erc.json["data"].as_str().unwrap()).unwrap();
            assert!(data.ends_with(&call.amount.to_be_bytes::<32>()));
            for bytes in [&erc.bytes, &trc.bytes] {
                assert!(bytes.windows(data.len()).any(|window| window == data));
            }
        }
    }
}

#[test]
fn invalid_token_amount() {
    for input in [
        "-1",
        "115792089237316195423570985008687907853269984665640564039457584007913129639936",
    ] {
        assert!(input.parse::<U256>().is_err());
    }
}

#[test]
fn native_amount() {
    let native = |amount| Call {
        method: Method::Native,
        token: [0; 20],
        to: [2; 20],
        amount,
    };
    assert!(eth::Transaction::build([1; 20], native(U256::ZERO)).is_err());
    assert!(tron::Transaction::build([1; 20], native(U256::ZERO)).is_err());
    assert!(tron::Transaction::build([1; 20], native(U256::from(i64::MAX))).is_ok());
    assert!(tron::Transaction::build([1; 20], native(U256::from(1u64 << 63))).is_err());
    let eth = eth::Transaction::build([1; 20], native(U256::MAX)).unwrap();
    assert_eq!(eth.json["value"], "ff".repeat(32));
}
