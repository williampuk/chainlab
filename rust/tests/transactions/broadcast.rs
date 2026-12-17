use super::Result;
use serde_json::{Value, json};
use std::time::Duration;

pub enum Network {
    Sepolia,
    Shasta,
}

impl Network {
    fn request(&self, wire: &[u8]) -> (&'static str, Value) {
        let encoded = hex::encode(wire);
        match self {
            Self::Sepolia => (
                "https://ethereum-sepolia-rpc.publicnode.com",
                json!({"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":[format!("0x{encoded}")]}),
            ),
            Self::Shasta => (
                "https://api.shasta.trongrid.io/wallet/broadcasthex",
                json!({"transaction":encoded}),
            ),
        }
    }

    pub fn submit(&self, wire: &[u8], tx_id: &str) -> Result<()> {
        if tx_id.len() != 64 || wire.is_empty() {
            return Err("missing signed bytes or transaction ID".into());
        }
        let (url, request) = self.request(wire);
        let mut response = ureq::post(url)
            .config()
            .timeout_global(Some(Duration::from_secs(15)))
            .max_redirects(0)
            .build()
            .send_json(request)?;
        if !response.status().is_success() {
            return Err(format!("broadcast HTTP {}", response.status()).into());
        }
        self.check_response(response.body_mut().read_json()?, tx_id)
    }

    fn check_response(&self, reply: Value, tx_id: &str) -> Result<()> {
        let confirmed = match self {
            Self::Sepolia => reply["result"]
                .as_str()
                .is_some_and(|id| id.eq_ignore_ascii_case(&format!("0x{tx_id}"))),
            Self::Shasta => {
                reply["result"] == true
                    && reply["txid"]
                        .as_str()
                        .is_some_and(|id| id.eq_ignore_ascii_case(tx_id))
            }
        };
        if !confirmed || !reply["error"].is_null() || !reply["Error"].is_null() {
            return Err(format!("node did not confirm submission of {tx_id}: {reply}").into());
        }
        Ok(())
    }
}

// A successful HTTP response alone does not confirm the submitted transaction.
#[test]
fn broadcast_responses() {
    use Network::{Sepolia, Shasta};
    let id = "ab".repeat(32);
    for (network, reply, accepted) in [
        (Sepolia, json!({"result": format!("0x{id}")}), true),
        (Sepolia, json!({"error":{"message":"nonce too low"}}), false),
        (
            Sepolia,
            json!({"result":format!("0x{}", "cd".repeat(32))}),
            false,
        ),
        (Shasta, json!({"result":true,"txid":id}), true),
        (
            Shasta,
            json!({"result":false,"txid":id,"code":"TAPOS_ERROR"}),
            false,
        ),
        (Shasta, json!({"result":true,"txid":"wrong"}), false),
        (Shasta, json!({"Error":"invalid transaction"}), false),
    ] {
        assert_eq!(network.check_response(reply, &id).is_ok(), accepted);
    }
}
