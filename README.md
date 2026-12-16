# chainlab

A multi-chain playground for building and signing transactions, experimenting with smart contracts, and sharing blockchain utilities in Go and Rust.

Go packages live under `example.com/chainlab/{eth,tron,shared}`. Rust exposes `chainlab::{eth, tron, shared}`. Existing TRON callers should import the `tron` module. Both chains reuse address derivation, token ABI encoding and recoverable secp256k1 signatures from `shared`.

## Transaction libraries

Use Go 1.25+ and Rust 1.94.1+ with Cargo. Once dependencies are cached, the transaction tests run offline.

| Network | Go | Rust |
| --- | --- | --- |
| Ethereum | [go-ethereum](https://github.com/ethereum/go-ethereum) legacy transactions and EIP-155 signer | [Alloy](https://github.com/alloy-rs/alloy) `TxLegacy` and `SignableTransaction` |
| TRON | [GoTRON SDK](https://github.com/fbsobreira/gotron-sdk) generated contract and transaction types with Go protobuf | [Anychain TRON](https://crates.io/crates/anychain-tron) contract builders, transaction parameters and generated protobuf types |

GoTRON's high-level transfer builder calls a node. We populate its generated types locally so the supplied block reference and clock determine the signing digest. Both chains use go-ethereum's ABI package in Go and Alloy's Solidity bindings in Rust for token calls. The JSON views keep the hex fields used by the signing examples.

## Testnet experiments

Use **TRON Shasta** (TRONSCAN Shasta) for TRX and TRC-20 experiments and **Ethereum Sepolia** for ETH and ERC-20 experiments in both languages.

### Start here

From the repository root, run the following with Go, Rust (Cargo), Python 3 and curl installed.

```sh
python3 check_testnets.py
```

This optional check reads public nodes and signs locally. **It never broadcasts.** You need no wallet or funds. The printed inputs change between runs. A match means Go and Rust produced identical signed bytes for each example. Nothing will appear on [Shasta TRONSCAN](https://shasta.tronscan.org/) or [Sepolia Etherscan](https://sepolia.etherscan.io/) until a transaction is submitted.

Follow [the Go example](go/testnet/testnet_test.go) or [the Rust example](rust/tests/testnet.rs) from top to bottom.

1. **Choose the sender.** The public key determines the owner's address. Both examples use the same publicly known test key so their signatures can be compared. Never fund that account. For your own experiments use a separate disposable testnet key and keep it out of source control.
2. **Choose the action.** A native transfer sends ETH or TRX directly. A token transfer calls a contract, which updates its own balance records. The sample sends one smallest unit locally. For a token with six decimal places, 50 base units means 0.000050 tokens.
3. **Build with current inputs.** See the table below. The check uses a public example account for the nonce and a simple transfer for the gas estimate. The token addresses and token fee caps are placeholders. No deployed token contract is exercised.
4. **Sign and verify.** The builder serializes the fields into bytes and hashes them into a 32-byte digest. Signing authorizes that exact digest. Verification checks the signer locally. Changing an amount, fee or recipient requires building and signing again.
5. **Read the result.** The script compares SHA-256 fingerprints of the signed bytes. These comparison values are separate from the transaction IDs used by explorers. For the transaction ID, look at the signed JSON field `txID`.

| Network | Go / Rust entry points | Inputs to refresh for your account |
| --- | --- | --- |
| Sepolia | `eth.BuildSepolia` / `eth::Transaction::build_sepolia` | Confirm chain ID 11155111. Get the sender's pending nonce with `eth_getTransactionCount`, price per gas unit in wei with `eth_gasPrice`, and a gas estimate with `eth_estimateGas` for the actual sender, destination, value and data. |
| Shasta | `tron.BuildShasta` / `tron::Transaction::build_shasta` | Get `blockID` from [Shasta getnowblock](https://api.shasta.trongrid.io/wallet/getnowblock), decode its 64 hex digits into 32 bytes, and pass current Unix time in milliseconds. Use zero for the native transfer fee-limit argument or a positive contract fee cap in sun for tokens. |

Sepolia's nonce is the sender's transaction sequence number. Two transactions using the same nonce compete for the same slot. The Shasta builder derives a reference from the supplied block and by default sets expiration one minute after the supplied time. It cannot tell which network supplied that block. Always fetch it from Shasta and rebuild if it expires.

For a real testnet submission, check balances, contract address, token decimals and allowances first. Local signature verification cannot establish that a node will accept the transaction or a contract will succeed. See the [Ethereum RPC reference](https://ethereum.org/developers/docs/apis/json-rpc/) and [TRON transaction guide](https://developers.tron.network/docs/transaction).

## Offline signing

Use the Go and Rust tests as editable utilities for building and inspecting real transaction data. They start with saved example inputs and never broadcast. Run either test suite from the repository root. Each prints the signing digest, signed JSON and full signed transaction in hex. A fresh secp256k1 key is generated in memory on every run.

```sh
(cd go && go test -count=1 -v ./...)
(cd rust && cargo test --locked -- --nocapture)
```

In [go/tron/tron_test.go](go/tron/tron_test.go), set `blockIDHex` to the 64 hex digits of the Shasta block ID without `0x`, `timestampMS` to Unix milliseconds and `feeLimitSun` to the contract fee cap in sun. Run `(cd go && go test -count=1 -v -run TestTransactions ./tron)` to inspect the resulting JSON. Keep these values fixed when testing an external signature. The regression vectors use a separate fixed block.

In [rust/tests/tron.rs](rust/tests/tron.rs), paste a full Shasta `blockID` into `BLOCK_ID_HEX` and set `TIMESTAMP_MS` in Unix milliseconds. Run `(cd rust && cargo test --test tron transactions -- --nocapture)` to inspect `ref_block_bytes` and `ref_block_hash` in the JSON. The external signature test shares these inputs. Keep them unchanged between signing and verification. The regression vectors use a separate fixed block.

**TRON timing** — Set `timestampMS` (Go) or `TIMESTAMP_MS` (Rust) to **0** to use the current clock once per run. Set `lifetimeMS` or `LIFETIME_MS` to the number of milliseconds before expiration (default 60,000). Updating the clock does not refresh the block ID. For external signing, copy the printed timestamp back into the test before rerunning with the signature. Changing any signed input requires a new signature.

### Build a token transfer

Paste the contract deployed on your testnet into the matching constant. The supplied addresses are placeholders.

| Network | Go | Rust | Accepted address |
| --- | --- | --- | --- |
| Shasta TRC-20 | [`trc20Contract`](go/tron/tron_test.go) | [`TRC20_CONTRACT`](rust/tests/tron.rs) | `T…` Base58Check, `41` + 40 hex digits, or 40 hex digits |
| Sepolia ERC-20 | [`erc20Contract`](go/eth/eth_test.go) | [`ERC20_CONTRACT`](rust/tests/eth.rs) | 40 hex digits with optional `0x`. Case is ignored and the Ethereum checksum is unchecked. |

Set `recipientAddress` (Go) or `RECIPIENT_ADDRESS` (Rust) using the same format. Edit the transfer amount in `cases` in base units. Run the transaction tests above. For the transfer, look for `a9059cbb` at the start of the call data. The contract appears in TRON’s `contract_address` or Ethereum’s `to`. The recipient is encoded in the call data. The other token calls share the contract and use the recipient as the spender for approvals.

To sign the transfer externally, select index 1 in the external signature test instead of index 0 (native). Adjust the Rust array length if adding or removing rows. Fixed hash checks have their own inputs.

| Call | Meaning |
| --- | --- |
| Native | Send 1 TRX (1,000,000 sun) or 1 ETH (10¹⁸ wei) |
| transfer | Send 50 token base units to the recipient |
| approve | Give the spender in To an allowance of 50 base units |
| transferFrom | The signer spends from From using an existing allowance |
| approveFrom | Custom example assuming approveFrom(address,address,uint256) with source, spender and amount. Check the deployed ABI before using it. |

Token amounts use the token's decimals. These examples restrict all amounts to positive signed 64-bit integers, even though token contracts accept uint256. The parsers return 20-byte addresses for ABI arguments. The TRON builder adds the 41 prefix for protobuf fields.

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

Open `TestExternalSignature` in [Go TRON](go/tron/tron_test.go) or [Go ETH](go/eth/eth_test.go), or `external_signature` in [Rust TRON](rust/tests/tron.rs) or [Rust ETH](rust/tests/eth.rs).

1. Set Go `publicKey` or Rust `public_key` to your secp256k1 public key. Paste the Base64 DER string directly (for example, `MFYwEAYH…`), without PEM headers. Line breaks and omitted trailing padding are accepted. You can also paste hex (optional `0x`) or use `"@/absolute/path/signer.der"` or `"@/absolute/path/signer.sec"` for binary files. Both accept DER SubjectPublicKeyInfo and raw SEC1 points (33-byte compressed or 65-byte uncompressed). Leave it empty to use the owner address instead. Keep private keys with your signer.
2. Set `caseIndex` or `case_index` to 0 for native, 1 for token transfer, or 2 for approval. Check the transaction inputs, including Shasta timing or Sepolia nonce and gas. Run the matching command.

```sh
(cd go && go test -count=1 -v -run TestExternalSignature ./tron)
(cd go && go test -count=1 -v -run TestExternalSignature ./eth)
(cd rust && cargo test --test tron external_signature -- --ignored --nocapture)
(cd rust && cargo test --test eth external_signature -- --ignored --nocapture)
```

3. Check the derived 20-byte owner and unsigned JSON. Sign the printed digest directly. Keep all inputs fixed for the second run, including the printed TRON timestamp. Supply Go `signatureHex` or export Rust `ETH_SIGNATURE` or `TRON_SIGNATURE` and rerun to verify and print signed JSON and bytes.

Use hex without 0x, containing 32-byte big-endian R, 32-byte big-endian S and one recovery byte (00 or 01). For DER output, decode and pad the scalars first. If the signer omits the recovery byte, try both values and keep the one that verifies for the expected owner. An empty signature stops after printing the unsigned transaction and digest.

The offline TRON fixtures use invented addresses, a synthetic block reference and expired timestamps. They cannot be broadcast. Live transactions require a recent block reference, fresh timestamps, actual addresses and an appropriate fee limit. No node connection or funds are needed here.

See the [TRON transaction guide](https://developers.tron.network/docs/transaction), [protobuf schema](https://github.com/tronprotocol/protocol/blob/master/core/Tron.proto) and [TRC-20 interface](https://developers.tron.network/docs/trc20-protocol-interface).
