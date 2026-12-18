package transactions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"example.com/chainlab/shared"
	"example.com/chainlab/tron"
	"github.com/holiman/uint256"
)

// Copy a row and give it a unique name. CHAINLAB_CASE selects one row.
// External publicKey accepts Base64, hex or @file (DER SPKI or SEC1).
// Leave publicKey empty to use owner. Leave signature empty for a preview.
// Use signature{der: "..."} or signature{hex: "..."} to verify instead.
// Broadcasting requires both broadcast: true and an exact CHAINLAB_CASE.
func TestTRONTransactions(t *testing.T) {
	runCases(t, []tronCase{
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
	})
}

// Paste raw_to_sign_hex or bytes in hex (optional 0x) or standard Base64.
// TRON also accepts the unsigned envelope. Its timestamp and expiration stay fixed.
// For signed bytes leave signature empty. For unsigned input use the same options
// as TestTRONTransactions, including signature{der: "..."} and signer{publicKey: "..."}.
func TestTRONRawTransactions(t *testing.T) {
	runCases(t, []tronCase{
		{
			name:      "raw-tron-native",
			raw:       "CgK/8iIIMfLmHQBM7U1AkPb/lac0WmcIARJjCi10eXBlLmdvb2dsZWFwaXMuY29tL3Byb3RvY29sLlRyYW5zZmVyQ29udHJhY3QSMgoVQQAAAAAAAAAAAAAAAAAAAAAAAAABEhVBAAAAAAAAAAAAAAAAAAAAAAAAAAIYwIQ9cLCh/JWnNA==",
			signer:    signer{publicKey: "", owner: "0000000000000000000000000000000000000001"},
			signature: signature{hex: "", der: ""},
			broadcast: false,
		},

		{
			name:      "raw-tron-transfer",
			raw:       "0a02bff2220831f2e61d004ced4d4090f6ff95a7345aae01081f12a9010a31747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e54726967676572536d617274436f6e747261637412740a15412bb61520d97171dfa6f002026ac2261612cb773a12154100000000000000000000000000000000000000032244a9059cbb0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000003270b0a1fc95a734900180c2d72f",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
		},
	})
}

type tronCase struct {
	name      string
	signer    signer
	raw       string
	call      shared.Call
	params    shastaParams
	signature signature
	broadcast bool
}

type shastaParams struct {
	blockIDHex                           string
	timestampMS, lifetimeMS, feeLimitSun int64
}

func (c tronCase) caseName() string { return c.name }

func (c tronCase) run(t *testing.T, selected bool) {
	t.Helper()
	owner, key := c.signer.resolve(t, tron.ParseAddress)
	var tx *tron.Transaction
	var err error
	if c.raw != "" {
		var embedded []byte
		tx, embedded, err = tron.Decode(owner, rawBytes(t, c.raw))
		c.signature = c.signature.withEmbedded(t, embedded)
	} else {
		p := c.params
		id, decodeErr := hex.DecodeString(p.blockIDHex)
		if decodeErr != nil || len(id) != 32 {
			t.Fatal("blockIDHex must contain exactly 64 hex digits without 0x")
		}
		if p.timestampMS == 0 {
			p.timestampMS = time.Now().UnixMilli()
		}
		tx, err = tron.BuildShastaWithLifetime(owner, c.call, [32]byte(id), p.timestampMS, p.lifetimeMS, p.feeLimitSun)
	}
	if err != nil {
		t.Fatal(err)
	}
	// Only the serialized inner raw_data is hashed.
	var view struct {
		Raw  string                                `json:"raw_data_hex"`
		Data struct{ Timestamp, Expiration int64 } `json:"raw_data"`
	}
	if err := json.Unmarshal(tx.JSON, &view); err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(view.Raw)
	if err != nil || sha256.Sum256(raw) != tx.Hash {
		t.Fatal("TRON raw_data does not match digest")
	}
	t.Logf("timestamp_ms=%d\nexpiration_ms=%d", view.Data.Timestamp, view.Data.Expiration)
	t.Logf("owner=%x unsigned=%s\nraw_to_sign_hex=%s\nhash_algorithm=SHA-256\nhash=%x", owner, tx.JSON, view.Raw, tx.Hash)
	sig := c.signature.load(t, owner, key, tx.Hash)
	if sig == nil {
		t.Log("unsigned preview, skipping broadcast")
		return
	}
	signed, err := tx.WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	printSigned(t, c.name, shasta, signed.JSON, signed.Bytes, c.broadcast, selected)
}
