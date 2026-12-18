package transactions

import (
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/shared"
	"github.com/holiman/uint256"
)

// Copy a row and give it a unique name. CHAINLAB_CASE selects one row.
// External publicKey accepts Base64, hex or @file (DER SPKI or SEC1).
// Leave publicKey empty to use owner. Leave signature empty for a preview.
// Use signature{der: "..."} or signature{hex: "..."} to verify instead.
// Broadcasting requires both broadcast: true and an exact CHAINLAB_CASE.
func TestETHTransactions(t *testing.T) {
	runCases(t, []ethCase{
		{
			name:      "eth-native",
			signer:    signer{publicKey: "", owner: "0000000000000000000000000000000000000001"},
			signature: signature{hex: "", der: ""},
			broadcast: false,
			call: shared.Call{
				Method: eth.Native,
				To:     mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000002"), // recipient
				Amount: uint256.NewInt(1_000_000_000_000_000_000),                                      // 1 ETH in wei
			},
			params: eth.Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 21_000}, // gas price in wei
		},

		{
			name:      "eth-transfer",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: eth.Transfer,
				Token:  mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000003"),
				To:     mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000002"), // recipient
				Amount: uint256.MustFromDecimal("50"),                                                  // token base units
			},
			params: eth.Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},

		{
			name:      "eth-approve",
			signer:    signer{fixture: bob},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: eth.Approve,
				Token:  mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000003"),
				To:     mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000002"), // spender
				Amount: uint256.MustFromDecimal("50"),                                                  // token base units
			},
			params: eth.Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},

		{
			name:      "eth-transferFrom",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: eth.TransferFrom,
				Token:  mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000003"),
				From:   mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000004"),
				To:     mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000002"), // recipient
				Amount: uint256.MustFromDecimal("50"),                                                  // token base units
			},
			params: eth.Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},

		{
			name:      "eth-approveFrom",
			signer:    signer{fixture: bob},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: eth.ApproveFrom,
				Token:  mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000003"),
				From:   mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000004"),
				To:     mustAddress(t, eth.ParseAddress, "0x0000000000000000000000000000000000000002"), // spender
				Amount: uint256.MustFromDecimal("50"),                                                  // token base units
			},
			params: eth.Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},
	})
}

// Paste raw_to_sign_hex or bytes in hex (optional 0x) or standard Base64.
// For signed bytes leave signature empty. For unsigned input use the same options
// as TestETHTransactions, including signature{der: "..."} and signer{publicKey: "..."}.
func TestETHRawTransactions(t *testing.T) {
	runCases(t, []ethCase{
		{
			name:      "raw-eth-native",
			raw:       "0xef098504a817c800825208940000000000000000000000000000000000000002880de0b6b3a76400008083aa36a78080",
			signer:    signer{publicKey: "", owner: "0000000000000000000000000000000000000001"},
			signature: signature{hex: "", der: ""},
			broadcast: false,
		},

		{
			name:      "raw-eth-transfer",
			raw:       "+G0JhQSoF8gAgwGGoJQAAAAAAAAAAAAAAAAAAAAAAAAAA4C4RKkFnLsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAyg6o2p4CA",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
		},
	})
}

type ethCase struct {
	name      string
	signer    signer
	raw       string
	call      shared.Call
	params    eth.Params
	signature signature
	broadcast bool
}

func (c ethCase) caseName() string { return c.name }

func (c ethCase) run(t *testing.T, selected bool) {
	t.Helper()
	owner, key := c.signer.resolve(t, eth.ParseAddress)
	var tx *eth.Transaction
	var err error
	if c.raw != "" {
		var embedded []byte
		tx, embedded, err = eth.DecodeSepolia(owner, rawBytes(t, c.raw))
		c.signature = c.signature.withEmbedded(t, embedded)
	} else {
		tx, err = eth.BuildSepolia(owner, c.call, c.params)
	}
	if err != nil {
		t.Fatal(err)
	}
	if [32]byte(shared.Keccak(tx.Bytes)) != tx.Hash {
		t.Fatal("EIP-155 payload does not match digest")
	}
	t.Logf("owner=%x unsigned=%s\nraw_to_sign_hex=%x\nhash_algorithm=Keccak-256\nhash=%x", owner, tx.JSON, tx.Bytes, tx.Hash)
	sig := c.signature.load(t, owner, key, tx.Hash)
	if sig == nil {
		t.Log("unsigned preview, skipping broadcast")
		return
	}
	signed, err := tx.WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	printSigned(t, c.name, sepolia, signed.JSON, signed.Bytes, c.broadcast, selected)
}
