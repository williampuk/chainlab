# chainlab

A multi-chain playground for building and signing transactions, experimenting with smart contracts, and sharing blockchain utilities in Go and Rust.

Go packages live under `example.com/chainlab/{btc,eth,tron,shared}`. Rust exposes `chainlab::{btc, eth, tron, shared}`. Existing TRON callers should import the `tron` module. ETH and TRON reuse address derivation, token ABI encoding and recoverable secp256k1 signatures from `shared`.

## Transaction libraries

Use Go 1.25+ and Rust 1.94.1+ with Cargo. Once dependencies are cached, the transaction tests run offline.

| Network | Go | Rust |
| --- | --- | --- |
| Bitcoin | [btcd](https://github.com/btcsuite/btcd) wire, txscript and btcutil/psbt | [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin) transactions, PSBT and sighash cache |
| Ethereum | [go-ethereum](https://github.com/ethereum/go-ethereum) legacy transactions and EIP-155 signer | [Alloy](https://github.com/alloy-rs/alloy) `TxLegacy` and `SignableTransaction` |
| TRON | [GoTRON SDK](https://github.com/fbsobreira/gotron-sdk) generated contract and transaction types with Go protobuf | [Anychain TRON](https://crates.io/crates/anychain-tron) contract builders, transaction parameters and generated protobuf types |

GoTRON's high-level transfer builder calls a node. We populate its generated types locally so the supplied block reference and clock determine the signing digest. ETH and TRON use go-ethereum's ABI package in Go and Alloy's Solidity bindings in Rust for token calls. The JSON views keep the hex fields used by the signing examples.

## Running tests

All Go and Rust tests run offline with the checked-in settings and never broadcast. Run these commands from the repository root.

### Full test suites

```sh
(cd go && go test -count=1 ./...)
(cd rust && cargo test --locked)
```

### Transaction suite only

```sh
(cd go && go test -count=1 ./transactions)
(cd rust && cargo test --locked --test transactions)
```

To list all tests in the Rust `transactions` suite:

```sh
(cd rust && cargo test --locked --test transactions -- --list)
```

### One chain table or a single row

Use the test names in [Transaction utility](#transaction-utility) to run a single builder or raw table with full output:

```sh
# Go: one chain table
(cd go && go test -count=1 -v -run '^TestETHTransactions$' ./transactions)

# Rust: one chain table
(cd rust && cargo test --locked --test transactions eth::transactions -- --exact --nocapture)
```

To run one named row, set `CHAINLAB_CASE` alongside the matching chain test (required when `broadcast: true`). In Go, you can also run a single offline row with `-run '^TestName/case-name$'`:

```sh
# Go: single row (enables opt-in broadcast when broadcast: true)
(cd go && CHAINLAB_CASE=eth-native go test -count=1 -v -run '^TestETHTransactions$' ./transactions)

# Go: single row offline preview/signing only (never broadcasts)
(cd go && go test -count=1 -v -run '^TestETHTransactions/eth-native$' ./transactions)

# Rust: single row (enables opt-in broadcast when broadcast: true)
(cd rust && CHAINLAB_CASE=eth-native cargo test --locked --test transactions eth::transactions -- --exact --nocapture)
```

Always pair `CHAINLAB_CASE` with the test that owns that row; otherwise the other tables fail because the case name does not match their rows.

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

## Transaction utility

Open the chain file, edit a row and use your editor’s **Run Test** action beside that table. Each test runs only the table in its own chain file. In Rust, run `transactions()` to build transactions or `raw_transactions()` to load saved bytes or PSBTs. Go includes the chain in each test name.

| Chain | Go | Rust (`--test transactions`) |
| --- | --- | --- |
| ETH and ERC-20 | [eth_test.go](go/transactions/eth_test.go) · `TestETHTransactions` / `TestETHRawTransactions` | [eth.rs](rust/tests/transactions/eth.rs) · `eth::transactions` / `eth::raw_transactions` |
| TRON and TRC-20 | [tron_test.go](go/transactions/tron_test.go) · `TestTRONTransactions` / `TestTRONRawTransactions` | [tron.rs](rust/tests/transactions/tron.rs) · `tron::transactions` / `tron::raw_transactions` |
| [Bitcoin PSBTs](#bitcoin-psbts) | [btc_test.go](go/transactions/btc_test.go) · `TestBTCTransactions` / `TestBTCRawTransactions` | [btc.rs](rust/tests/transactions/btc.rs) · `btc::transactions` / `btc::raw_transactions` |

Copy a row in the chain's file and give it a unique name. Set its signer, call, network parameters, signature and broadcast flag. Each row is independent. Set `CHAINLAB_CASE` to the exact row name to run just that row, or leave it unset to run the whole table offline. The regression vectors and `check_testnets.py` are separate.

### Build a transaction

Run a single example from the repository root. With the checked-in settings these commands only print the signing input.

```sh
(cd go && CHAINLAB_CASE=tron-native go test -count=1 -v -run '^TestTRONTransactions$' ./transactions)
(cd rust && CHAINLAB_CASE=tron-native cargo test --locked --test transactions tron::transactions -- --exact --nocapture)
```

For another TRON row, replace `tron-native` with its name. For ETH, use `TestETHTransactions` or `eth::transactions` and an ETH row such as `eth-transfer`. Address and amount literals are parsed when constructing the selected table, so keep them valid in every row.

| Action | Go row | Rust row |
| --- | --- | --- |
| Use a public key or fallback owner address | `signer: signer{publicKey: "", owner: "..."}` | `signer: Signer::External { public_key: "", owner: "..." }` |
| Choose a public fixture | `signer: signer{fixture: alice}` or `bob` | `signer: Signer::Fixture(ALICE)` or `BOB` |
| Print only, with either signer | `signature: signature{}` | `signature: Signature::None` |
| Generate and verify a signature with the chosen fixture | `signature: signature{signWithFixture: true}` | `signature: Signature::SignWithFixture` |
| Verify supplied DER | `signature: signature{der: "..."}` | `signature: Signature::Der("...".into())` |
| Verify supplied recoverable hex | `signature: signature{hex: "..."}` | `signature: Signature::Hex("...".into())` |

**Never fund the public fixture accounts.** Both languages derive identical keypairs for Alice and Bob. Leave private keys with your own signer for real transactions.

### Inspect or sign saved transaction bytes

In the same chain file, copy a row from the second table. For ETH or TRON, set the signer and paste your transaction into `raw` in Go or `Payload::Raw(...)` in Rust. Use hex with optional `0x` or standard Base64 with or without padding. Leave the signature empty and `broadcast` false for inspection. No `Call` or `params` are needed.

```sh
(cd go && CHAINLAB_CASE=raw-tron-native go test -count=1 -v -run '^TestTRONRawTransactions$' ./transactions)
(cd rust && CHAINLAB_CASE=raw-tron-native cargo test --locked --test transactions tron::raw_transactions -- --exact --nocapture)
```

Use `raw-tron-transfer` to sign locally with Alice. For ETH, run `TestETHRawTransactions` or `eth::raw_transactions` with `raw-eth-native` or `raw-eth-transfer`.

| Network | Accepted bytes | Details to check |
| --- | --- | --- |
| Sepolia | Legacy EIP-155 signing payload (`raw_to_sign_hex`) or signed transaction (`bytes`) | Chain ID, nonce, gas, wei value, destination and data. An unsigned payload has no sender, so the selected signer supplies it. |
| Shasta | Inner protobuf `raw_data` (`raw_to_sign_hex`), unsigned envelope or signed `bytes` | Owner, block reference, Unix timestamp and expiration in ms, amount or fee limit in sun. Supports single-owner TRX transfers and contract calls without attached funds. |

For matching token calls, `decoded_call` shows the method, recipient or spender, optional source and decimal amount in base units. Check the contract address and ABI before signing. The original calldata stays visible.

Unsigned input uses the same signature options as the builder table. For signed bytes, keep `signature{}` in Go or `Signature::None` in Rust. The utility verifies the embedded signature against the selected owner and rejects a second signature. Submission still requires `broadcast: true` and the exact `CHAINLAB_CASE`.

TRON stores only part of the reference block ID and has no embedded chain ID. Confirm the block came from Shasta before submission. The raw utility preserves the original times, even after expiration. Use the builder table to refresh an expired transaction and sign it again.

### Transaction details

| Network | Parameters | Accepted address |
| --- | --- | --- |
| Shasta TRX and TRC-20 | Go `shastaParams`, Rust `ShastaParams` | `T…` Base58Check, `41` + 40 hex digits, or 40 hex digits |
| Sepolia ETH and ERC-20 | Go `eth.Params`, Rust `eth::Params` | 40 hex digits with optional `0x`. Case is ignored and the Ethereum checksum is unchecked. |

For token transfers, edit the contract, recipient and amount in the row’s `Call`. Look for `a9059cbb` at the start of the transfer call data. The contract appears in TRON’s `contract_address` or Ethereum’s `to`. The recipient is encoded in the call data.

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

## Bitcoin PSBTs

Edit the BTC rows in [Go](go/transactions/btc_test.go) or [Rust](rust/tests/transactions/btc.rs). The examples use **Bitcoin Testnet4**, public fixture keys and fake outpoints. Never fund the fixture addresses. All cases run offline by default.

| Task | Case | Default action |
| --- | --- | --- |
| Build a native SegWit spend | `btc-p2wpkh` | Preview for external signing |
| Build a nested SegWit spend | `btc-p2sh-p2wpkh` | Sign with Bob |
| Load a saved native spend | `raw-btc-p2wpkh` | Sign with Alice |
| Load a saved nested spend | `raw-btc-p2sh-p2wpkh` | Preview for external signing |

```sh
(cd go && CHAINLAB_CASE=btc-p2wpkh go test -count=1 -v -run '^TestBTCTransactions$' ./transactions)
(cd rust && CHAINLAB_CASE=btc-p2wpkh cargo test --locked --test transactions btc::transactions -- --exact --nocapture)
(cd go && CHAINLAB_CASE=raw-btc-p2sh-p2wpkh go test -count=1 -v -run '^TestBTCRawTransactions$' ./transactions)
(cd rust && CHAINLAB_CASE=raw-btc-p2sh-p2wpkh cargo test --locked --test transactions btc::raw_transactions -- --exact --nocapture)
```

### Build or inspect a payment

Use `btc.Build` / `btc::Transaction::build` with a BTC `Call` and `Params`. Each input needs the previous txid in explorer order, zero-based output index, owner address, exact value in satoshis and sequence. You can mix P2WPKH and P2SH-P2WPKH inputs. For a nested input, `btc.Owner` / `btc::owner` returns the address and redeem script. The tables derive the script from the matching signer when omitted. A P2SH address alone cannot identify the witness program.

List every payment and change output. Other destination address types are allowed. The builder checks that inputs minus outputs equal the explicit fee in satoshis. New transactions use version 2. Lock time is zero by default, a block height below 500,000,000 or Unix seconds starting at that threshold. At least one sequence must be below `0xffffffff` for lock time to apply. The examples use `0xfffffffd`.

To inspect an existing payment, paste a Base64 or hex [BIP174 PSBT v0](https://bips.dev/174/) in the raw table and clear `signers`. The decoder accepts unfinalized PSBTs with a witness UTXO per input and a matching redeem script for each nested input. It verifies existing partial signatures. Check each outpoint, amount and script against a trusted source before signing. The utility cannot check whether a UTXO exists or is unspent. A PSBT does not identify the network.

### Sign each input

Supply one signer entry per input in order. Leave a signature empty to skip that input. You can use a fixture or paste a public key in the formats described [below](#try-an-external-signer). An empty public key uses the owner from the input. For a PSBT-aware signer, use `psbt` and paste its returned unfinalized PSBT into the raw table. For a detached ECDSA signer, use the matching input's [BIP143](https://bips.dev/143/) signing data with `SIGHASH_ALL`.

| Signer behavior | Hex field to decode to bytes |
| --- | --- |
| Applies SHA-256 twice | `raw_to_sign_hex` |
| Applies SHA-256 once | `single_sha256_signer_input_hex` |
| Signs a 32-byte digest directly | `hash` |

Supply bare DER without a sighash byte, or recoverable hex. Rust's native preview reads `BTC_SIGNATURE_DER` or `BTC_SIGNATURE`. Each verified signature becomes a PSBT partial signature. The utility prints the resulting PSBT in Base64 as `result_psbt` and hex as `bytes`. Once all inputs are signed, it also prints the extracted transaction as `wire_hex` and its `txID`. Only the extracted transaction can be submitted. Optional BTC submission uses [mempool.space Testnet4](https://mempool.space/testnet4/docs/api/rest) and requires the same explicit broadcast flag and case selection described below.

## Ethereum and ERC-20

Use `eth.Build` or `eth::Transaction::build` with an owner and call. Native transfers send wei to the recipient. Token calls send zero ETH to the contract and encode the arguments in calldata. The [ERC-20 standard](https://eips.ethereum.org/EIPS/eip-20) covers transfer, approve and transferFrom. Only use approveFrom with a contract that implements that extension.

The examples use legacy [EIP-155](https://eips.ethereum.org/EIPS/eip-155) with Sepolia chain ID 11155111, nonce 9, gas price 20 gwei and gas limits of 21,000 for ETH or 100,000 for tokens. The utility uses the supplied network parameters and runs offline by default.

- Unsigned bytes are the EIP-155 RLP signing payload. Its Keccak-256 digest is `Hash` in Go and `hash` in Rust. The owner is checked during recovery and is absent from the payload.
- Use the same signing and verification methods as TRON below. Supply low-S signatures with recovery byte 00 or 01. The builder computes the chain-specific v.
- Signed bytes are the wire transaction. The signing digest stays unchanged. The signed JSON includes `txID`, the Keccak-256 hash of the signed bytes. The JSON is for inspection. Fields from nonce through data show raw hex bytes, with zero encoded as an empty string.

## TRON signing

1. Call Go Build or Rust Transaction::build with the owner and call. The transaction holds the full unsigned JSON, outer protobuf bytes and a 32-byte hash. Treat these outputs as read-only. Rebuild to change a field.
2. The transaction ID is SHA-256 of the serialized inner `raw_data`. Use the signing input described below with secp256k1 ECDSA.
3. Sign/sign returns a signed copy. WithSignature/with_signature accepts an external signature. Both leave the ID unchanged. Verify/verify checks a detached signature against the original build by recovering the public key and comparing its address to the owner. It assumes a single default owner and does not validate arbitrary edited JSON or check network state.

## Try an external signer

1. Start with `eth-native` or `tron-native` and keep `broadcast: false`. Set `publicKey` or `public_key` to a secp256k1 public key in DER SubjectPublicKeyInfo or SEC1 format (33-byte compressed or 65-byte uncompressed). Supply Base64 without PEM headers, hex with optional `0x`, or a binary file such as `@/absolute/path/signer.der`. Leave the key empty to use the row’s `owner` address.
2. Edit the call and parameters in that same row. Leave the signature empty and run the single-row command above. Check the owner, unsigned JSON and signing input. Freeze all inputs for the next run. On TRON, if you used time zero, paste the printed `timestamp_ms` back into the row before signing.
3. If your signer hashes internally, decode `raw_to_sign_hex` to bytes and sign them with the printed `hash_algorithm` and no message prefix. ETH uses Keccak-256 over unsigned EIP-155 RLP. TRON uses SHA-256 over the inner protobuf `raw_data`. A SHA-256-only signer cannot hash the ETH payload correctly. If your signer takes a digest, use the 32 bytes in `hash` with hashing disabled.
4. Set one signature input and rerun the same row. A valid signature prints `signature_verified=true`, the signed JSON and the complete signed wire transaction in `bytes`. A mismatch stops before submission.

The Rust native rows use `Signature::Env` to read `ETH_SIGNATURE` or `ETH_SIGNATURE_DER`, and `TRON_SIGNATURE` or `TRON_SIGNATURE_DER`. Leave both variables for a row unset to preview it. You can replace this field with a literal from the table above.

**DER** accepts Base64, hex with optional `0x`, or a binary file such as `@/absolute/path/signature.der`. Verification normalizes high S and tries recovery IDs 0 and 1 against the owner and digest. **Recoverable hex** uses 32-byte big-endian R, 32-byte big-endian S and one recovery byte (`00` or `01`), without a `0x` prefix.

## Optional testnet broadcast

All rows start with `broadcast: false`. For submission, replace the example addresses and refresh the network inputs above. Shasta requires a recent block and an unexpired transaction. Inspect and verify the transaction first, then set **`broadcast: true`** and run the command with **`CHAINLAB_CASE` set to that exact row**. Reset the flag afterwards. An unselected table run or a missing signature never sends anything.

The utility submits the signed bytes to Sepolia via [eth_sendRawTransaction](https://ethereum.org/en/developers/docs/apis/json-rpc/#eth_sendrawtransaction) or Shasta via [BroadcastHex](https://developers.tron.network/reference/broadcasthex). It checks the returned transaction ID against the locally signed transaction. `broadcast_accepted=true` means the node accepted the submission. Check the explorer for execution and confirmation. If a request times out, check the transaction ID before retrying.

See the [TRON transaction guide](https://developers.tron.network/docs/transaction), [protobuf schema](https://github.com/tronprotocol/protocol/blob/master/core/Tron.proto) and [TRC-20 interface](https://developers.tron.network/docs/trc20-protocol-interface).
