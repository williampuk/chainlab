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

Use the Go and Rust tests as editable utilities for building and inspecting real transaction data. They start with saved example inputs and never broadcast. Run either test suite from the repository root. Each prints the raw signing input in hex, the hash algorithm, the signing digest, signed JSON and full signed transaction in hex. Each local signing case generates its own fresh secp256k1 key in memory.

```sh
(cd go && go test -count=1 -v ./...)
(cd rust && cargo test --locked -- --nocapture)
```

### Add transactions to the table

Each chain has one table-driven test in each language. Open `TestTransactions` in Go or `transactions` in Rust. Copy a row in `cases`, give it a distinct name such as `transferLarge`, and edit its `call` and `params`. You can repeat the same method with different inputs. Each row produces a separate signed transaction with its own key. External signing and fixed vectors keep separate inputs.

| Network | Go | Rust | Accepted address |
| --- | --- | --- | --- |
| Shasta TRX and TRC-20 | [Go TRON](go/tron/tron_test.go) | [Rust TRON](rust/tests/tron.rs) | `T…` Base58Check, `41` + 40 hex digits, or 40 hex digits |
| Sepolia ETH and ERC-20 | [Go ETH](go/eth/eth_test.go) | [Rust ETH](rust/tests/eth.rs) | 40 hex digits with optional `0x`. Case is ignored and the Ethereum checksum is unchecked. |

Run every row in both tables from the repository root.

```sh
(cd go && go test -count=1 -v -run '^TestTransactions$' ./eth ./tron)
(cd rust && cargo test --locked --test eth --test tron transactions -- --exact --nocapture)
```

For a token transfer, edit `Token`, `To` and `Amount` in Go or `token`, `to` and `amount` in Rust. Replace the placeholder contract and recipient and enter the amount in token base units. To build only the row named `transfer`, use Go’s subtest filter or set `CHAINLAB_CASE` for Rust.

```sh
(cd go && go test -count=1 -v -run '^TestTransactions$/^transfer$' ./tron)
(cd go && go test -count=1 -v -run '^TestTransactions$/^transfer$' ./eth)
(cd rust && CHAINLAB_CASE=transfer cargo test --locked --test tron transactions -- --exact --nocapture)
(cd rust && CHAINLAB_CASE=transfer cargo test --locked --test eth transactions -- --exact --nocapture)
```

Both languages parse the addresses and amounts when creating the table, before filtering rows. Keep those fields valid in every row.

Look for `a9059cbb` at the start of the transfer call data. The contract appears in TRON’s `contract_address` or Ethereum’s `to`. The recipient is encoded in the call data.

**Shasta inputs** — Set `blockIDHex` (Go) or `block_id_hex` (Rust) to the full 64 hex digits of the Shasta block ID without `0x`. Set `timestampMS` or `timestamp_ms` to Unix milliseconds, or use `0` to read the clock once for that case. Set `lifetimeMS` or `lifetime_ms` to the milliseconds until expiration (default 60,000). Token calls also need a positive `feeLimitSun` or `fee_limit_sun`. Updating the clock does not refresh the block ID.

**Sepolia inputs** — Set the sender’s nonce, gas price in wei per gas and gas limit in the case’s `params`. Each example starts with offline values.

| Call | Meaning |
| --- | --- |
| Native | Send 1 TRX (1,000,000 sun) or 1 ETH (10¹⁸ wei) |
| transfer | Send 50 token base units to the recipient |
| approve | Give the spender in To an allowance of 50 base units |
| transferFrom | The signer spends from From using an existing allowance |
| approveFrom | Custom example assuming approveFrom(address,address,uint256) with source, spender and amount. Check the deployed ABI before using it. |

### Amounts in base units

ERC-20 and TRC-20 transfers and approvals accept **0 through 2²⁵⁶ − 1**. Zero is useful for clearing an allowance. Enter a decimal integer in the individual test. For example, 100 tokens with 18 decimals is 100000000000000000000 base units.

| Language | Amount field | Example for 100 tokens with 18 decimals | Maximum |
| --- | --- | --- | --- |
| Go | `Amount *uint256.Int` | `uint256.MustFromDecimal("100000000000000000000")` | `new(uint256.Int).SetAllOne()` |
| Rust | `amount: U256` | `"100000000000000000000".parse().expect("token base units")` | `U256::MAX` |

Go uses `github.com/holiman/uint256`. Use `uint256.FromDecimal` to handle parse errors outside test literals. Rust uses `alloy_primitives::U256`. Negative amounts and 2²⁵⁶ or larger are out of range. The builders require a positive native amount, up to 2²⁵⁶ − 1 wei for ETH and 2⁶³ − 1 sun for TRX.

The address parsers return 20-byte addresses for ABI arguments. The TRON builder adds the 41 prefix for protobuf fields.

## Ethereum and ERC-20

Edit the [Go cases](go/eth/eth_test.go) or [Rust cases](rust/tests/eth.rs). Use `eth.Build` or `eth::Transaction::build` with an owner and call. Native transfers send wei to the recipient. Token calls send zero ETH to the contract and encode the arguments in calldata. The [ERC-20 standard](https://eips.ethereum.org/EIPS/eip-20) covers transfer, approve and transferFrom. Only use approveFrom with a contract that implements that extension.

The examples use legacy [EIP-155](https://eips.ethereum.org/EIPS/eip-155) with Sepolia chain ID 11155111, nonce 9, gas price 20 gwei and gas limits of 21,000 for ETH or 100,000 for tokens. Use disposable test keys. The fixtures do not query network state or broadcast transactions.

- Unsigned bytes are the EIP-155 RLP signing payload. Its Keccak-256 digest is `Hash` in Go and `hash` in Rust. The owner is checked during recovery and is absent from the payload.
- Use the same signing and verification methods as TRON below. Supply low-S signatures with recovery byte 00 or 01. The builder computes the chain-specific v.
- Signed bytes are the wire transaction. The signing digest stays unchanged. The signed JSON includes `txID`, the Keccak-256 hash of the signed bytes. The JSON is for inspection. Fields from nonce through data show raw hex bytes, with zero encoded as an empty string.

## TRON signing

1. Call Go Build or Rust Transaction::build with the owner and call. The transaction holds the full unsigned JSON, outer protobuf bytes and a 32-byte hash. Treat these outputs as read-only. Rebuild to change a field.
2. The transaction ID is SHA-256 of the serialized inner `raw_data`. Use the signing input described below with secp256k1 ECDSA.
3. Sign/sign returns a signed copy. WithSignature/with_signature accepts an external signature. Both leave the ID unchanged. Verify/verify checks a detached signature against the original build by recovering the public key and comparing its address to the owner. It assumes a single default owner and does not validate arbitrary edited JSON or check network state.

## Try an external signer

Open `TestExternalSignature` in [Go TRON](go/tron/tron_test.go) or [Go ETH](go/eth/eth_test.go), or `external_signature` in [Rust TRON](rust/tests/tron.rs) or [Rust ETH](rust/tests/eth.rs).

1. Set Go `publicKey` or Rust `public_key` to your secp256k1 public key. Paste the Base64 DER string directly (for example, `MFYwEAYH…`), without PEM headers. Line breaks and omitted trailing padding are accepted. You can also paste hex (optional `0x`) or use `"@/absolute/path/signer.der"` or `"@/absolute/path/signer.sec"` for binary files. Both accept DER SubjectPublicKeyInfo and raw SEC1 points (33-byte compressed or 65-byte uncompressed). Leave it empty to use the owner address instead. Keep private keys with your signer.
2. Edit the external signature test’s own `call` and `params`. It starts with a native transfer. To sign a token call, copy the `call` and `params` values from the desired table row into the external signature test, keeping your own signer settings. Run the matching command.

```sh
(cd go && go test -count=1 -v -run TestExternalSignature ./tron)
(cd go && go test -count=1 -v -run TestExternalSignature ./eth)
(cd rust && cargo test --test tron external_signature -- --ignored --nocapture)
(cd rust && cargo test --test eth external_signature -- --ignored --nocapture)
```

3. Check the derived 20-byte owner and unsigned JSON. Choose the signing input below. Keep all inputs fixed for the second run. If you used zero for the TRON timestamp, paste the printed timestamp into this test before rerunning it.

   - **Signer hashes internally** — Decode `raw_to_sign_hex` to bytes and send those bytes to the signer. If the signer explicitly accepts hex, paste the hex value directly. Use the printed `hash_algorithm` with no extra message prefix. ETH uses Keccak-256 over the EIP-155 RLP payload. TRON uses SHA-256 over the inner protobuf `raw_data` only. A SHA-256-only signer cannot hash the ETH payload correctly.
   - **Signer accepts a digest** — Use the 32 bytes in `hash` with hashing disabled. Hashing the raw input once with the listed algorithm produces this same digest.

   The `bytes` field printed after signing is the complete signed transaction. Keep it separate from `raw_to_sign_hex`.

4. Choose one signature format below and rerun the same command to verify and print the signed JSON and bytes. Leave both signature inputs empty on the first run.

| Signer output | Go test field | Rust environment variable |
| --- | --- | --- |
| DER-encoded ECDSA signature | `signatureDER` | `ETH_SIGNATURE_DER` or `TRON_SIGNATURE_DER` |
| Recoverable signature in hex | `signatureHex` | `ETH_SIGNATURE` or `TRON_SIGNATURE` |

**DER** accepts standard Base64 (such as `MEQC…`), hex (optional `0x`), or a binary file path prefixed with `@`. For example, set `const signatureDER = "@/absolute/path/signature.der"` in Go or `export ETH_SIGNATURE_DER='@/absolute/path/signature.der'` for Rust. Supply the DER bytes as returned by the signer. The test converts R and S to 32 bytes each, normalizes high S to low S, then tries recovery IDs 0 and 1 against the expected owner and transaction digest. A mismatch fails verification.

**Recoverable hex** uses 32-byte big-endian R, 32-byte big-endian S and one recovery byte (`00` or `01`), without a `0x` prefix.

The editable TRON examples use placeholder addresses and a historical block and timestamp. The fixed vectors use a synthetic block reference. They cannot be broadcast. Live transactions require a recent block reference, fresh timestamps, actual addresses and an appropriate fee limit. No node connection or funds are needed here.

See the [TRON transaction guide](https://developers.tron.network/docs/transaction), [protobuf schema](https://github.com/tronprotocol/protocol/blob/master/core/Tron.proto) and [TRC-20 interface](https://developers.tron.network/docs/trc20-protocol-interface).
