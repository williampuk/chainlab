# chainlab

A multi-chain playground for building and signing transactions, experimenting with smart contracts, and sharing blockchain utilities in Go and Rust.

Go packages live under `example.com/chainlab/{eth,tron,shared}`. Rust exposes `chainlab::{eth, tron, shared}`. Existing TRON callers should import the `tron` module. Both chains reuse address derivation, token ABI encoding and recoverable secp256k1 signatures from `shared`.

## Offline signing

Run either test suite from the repository root. Each prints the signing digest, signed JSON and full signed transaction in hex. A fresh secp256k1 key is generated in memory on every run.

```sh
(cd go && go test -count=1 -v ./...)
(cd rust && cargo test --locked -- --nocapture)
```

For TRON edit [Go cases](go/tron/tron_test.go) or [Rust cases](rust/tests/tron.rs). The first five rows also have matching regression hashes for a fixed example owner. Append new cases after those rows (adjust the Rust array length). Changing an existing example will require reviewing its expected hash.

| Call | Meaning |
| --- | --- |
| Native | Send 1 TRX (1,000,000 sun) or 1 ETH (10¹⁸ wei) |
| transfer | Send 50 token base units to the recipient |
| approve | Give the spender in To an allowance of 50 base units |
| transferFrom | The signer spends from From using an existing allowance |
| approveFrom | Custom example assuming approveFrom(address,address,uint256) with source, spender and amount. Check the deployed ABI before using it. |

Token amounts use the token's decimals. These examples restrict all amounts to positive signed 64-bit integers, even though token contracts accept uint256. Addresses in the tables are 20 bytes, like ETH. For a 21-byte TRON hex address, remove the leading 41 before entering it. The builder adds it back for protobuf fields. ABI arguments keep the ETH representation.

## Ethereum and ERC-20

Edit the [Go cases](go/eth/eth_test.go) or [Rust cases](rust/tests/eth.rs). Use `eth.Build` or `eth::Transaction::build` with an owner and call. Native transfers send wei to the recipient. Token calls send zero ETH to the contract and encode the arguments in calldata. The [ERC-20 standard](https://eips.ethereum.org/EIPS/eip-20) covers transfer, approve and transferFrom. Only use approveFrom with a contract that implements that extension.

The examples use legacy [EIP-155](https://eips.ethereum.org/EIPS/eip-155) with Sepolia chain ID 11155111, nonce 9, gas price 20 gwei and gas limits of 21,000 for ETH or 100,000 for tokens. Use disposable test keys. The fixtures do not query network state or broadcast transactions.

- Unsigned bytes are the RLP signing payload. Sign its Keccak-256 digest (`Hash` in Go, `hash` in Rust) directly. The owner is checked during recovery and is absent from the payload.
- Use the same signing and verification methods as TRON below. Supply low-S signatures with recovery byte 00 or 01. The builder computes the chain-specific v.
- Signed bytes are the wire transaction. The signing digest stays unchanged. The signed JSON includes `txID`, the Keccak-256 hash of the signed bytes. The JSON is for inspection. Fields from nonce through data show raw hex bytes, with zero encoded as an empty string.

## TRON signing

1. Call Go Build or Rust Transaction::build with the owner and call. The transaction holds the full unsigned JSON, outer protobuf bytes and a 32-byte hash. Treat these outputs as read-only. Rebuild to change a field.
2. The transaction ID is SHA-256 of the serialized inner raw_data. Sign that digest directly with secp256k1 ECDSA. Avoid extra hashing, ETH message prefixes and chain ID adjustment.
3. Sign/sign returns a signed copy. WithSignature/with_signature accepts an external signature. Both leave the ID unchanged. Verify/verify checks a detached signature against the original build by recovering the public key and comparing its address to the owner. It assumes a single default owner and does not validate arbitrary edited JSON or check network state.

## Try an external signer

Replace the placeholder owner in the external signature test with your signer's 40 hex digits. Run the corresponding command to print the first case's digest.

```sh
(cd go && go test -v -run TestExternalSignature ./eth ./tron)
(cd rust && cargo test external_signature -- --ignored --nocapture)
```

Sign the digest and rerun with the signature supplied. In Go fill in signatureHex. In Rust export ETH_SIGNATURE or TRON_SIGNATURE for the corresponding test. Use hex without 0x, containing 32-byte big-endian R, 32-byte big-endian S and one recovery byte (00 or 01). For DER output, decode and pad the scalars first. If the signer omits the recovery byte, try both values and keep the one that verifies for the expected owner. Empty placeholders only print the digest.

The TRON fixtures use invented addresses, a synthetic block reference and expired timestamps. They cannot be broadcast. Live transactions require a recent block reference, fresh timestamps, actual addresses and an appropriate fee limit. No node connection or funds are needed here.

See the [TRON transaction guide](https://developers.tron.network/docs/transaction), [protobuf schema](https://github.com/tronprotocol/protocol/blob/master/core/Tron.proto) and [TRC-20 interface](https://developers.tron.network/docs/trc20-protocol-interface).
