package transactions

import (
	"os"
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/shared"
	"example.com/chainlab/tron"
	"github.com/holiman/uint256"
)

// Copy a row and give it a unique name. CHAINLAB_CASE selects one row.
// External publicKey accepts Base64, hex or @file (DER SPKI or SEC1).
// Leave publicKey empty to use owner. Leave signature empty for a preview.
// Use signature{der: "..."} or signature{hex: "..."} to verify instead.
// Broadcasting requires both broadcast: true and an exact CHAINLAB_CASE.
func TestTransactions(t *testing.T) {
	cases := []transactionCase{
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

		{
			name:      "tron-native",
			signer:    signer{publicKey: "", owner: "0000000000000000000000000000000000000001"},
			signature: signature{hex: "", der: ""},
			broadcast: false,
			call: shared.Call{
				Method: tron.Native,
				To:     mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
				Amount: uint256.NewInt(1_000_000),                                               // 1 TRX in sun
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
			},
		},

		{
			name:      "tron-transfer",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: tron.Transfer,
				Token:  mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				To:     mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
				Amount: uint256.MustFromDecimal("50"),                                           // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},

		{
			name:      "tron-approve",
			signer:    signer{fixture: bob},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: tron.Approve,
				Token:  mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				To:     mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // spender
				Amount: uint256.MustFromDecimal("50"),                                           // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},

		{
			name:      "tron-transferFrom",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: tron.TransferFrom,
				Token:  mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				From:   mustAddress(t, tron.ParseAddress, "410000000000000000000000000000000000000004"),
				To:     mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
				Amount: uint256.MustFromDecimal("50"),                                           // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},

		{
			name:      "tron-approveFrom",
			signer:    signer{fixture: bob},
			signature: signature{signWithFixture: true},
			broadcast: false,
			call: shared.Call{
				Method: tron.ApproveFrom,
				Token:  mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				From:   mustAddress(t, tron.ParseAddress, "410000000000000000000000000000000000000004"),
				To:     mustAddress(t, tron.ParseAddress, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // spender
				Amount: uint256.MustFromDecimal("50"),                                           // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},
	}
	selected := os.Getenv("CHAINLAB_CASE")
	seen := make(map[string]bool)
	for _, tc := range cases {
		if tc.name == "" || seen[tc.name] {
			t.Fatalf("empty or duplicate case name %q", tc.name)
		}
		seen[tc.name] = true
	}
	if selected != "" && !seen[selected] {
		t.Fatalf("no transaction matched CHAINLAB_CASE=%q", selected)
	}
	for _, tc := range cases {
		if selected != "" && selected != tc.name {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, selected == tc.name)
		})
	}
}
