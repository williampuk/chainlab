package tron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"example.com/chainlab/shared"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/holiman/uint256"
)

// Copy a row to add another transaction, including another call to the same method.
// Use T... Base58Check or 41-prefixed hex for addresses.
func TestTransactions(t *testing.T) {
	cases := []struct {
		name   string
		call   Call
		params shastaParams
	}{
		{
			name: "native",
			call: Call{
				Method: Native,
				To:     mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
				Amount: uint256.NewInt(1_000_000),                            // 1 TRX in sun
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
			},
		},
		{
			name: "transfer",
			call: Call{
				Method: Transfer,
				Token:  mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				To:     mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
				Amount: uint256.MustFromDecimal("50"),                        // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},
		{
			name: "approve",
			call: Call{
				Method: Approve,
				Token:  mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				To:     mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // spender
				Amount: uint256.MustFromDecimal("50"),                        // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},
		{
			name: "transferFrom",
			call: Call{
				Method: TransferFrom,
				Token:  mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				From:   mustAddress(t, "410000000000000000000000000000000000000004"),
				To:     mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
				Amount: uint256.MustFromDecimal("50"),                        // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},
		{
			name: "approveFrom",
			call: Call{
				Method: ApproveFrom,
				Token:  mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKawPyGg"),
				From:   mustAddress(t, "410000000000000000000000000000000000000004"),
				To:     mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // spender
				Amount: uint256.MustFromDecimal("50"),                        // token base units
			},
			params: shastaParams{
				blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
				timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
				lifetimeMS:  60_000,            // ms until expiration
				feeLimitSun: 100_000_000,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkTransaction(t, tc.call, tc.params)
		})
	}
}

func mustAddress(t *testing.T, text string) Address {
	t.Helper()
	addr, err := ParseAddress(text)
	if err != nil {
		t.Fatalf("invalid address %q: %v", text, err)
	}
	return addr
}

type shastaParams struct {
	blockIDHex  string
	timestampMS int64
	lifetimeMS  int64
	feeLimitSun int64
}

func (p *shastaParams) build(t *testing.T, sender Address, call Call) *Transaction {
	t.Helper()
	id, err := hex.DecodeString(p.blockIDHex)
	if err != nil || len(id) != 32 {
		t.Fatal("blockIDHex must contain exactly 64 hex digits without 0x")
	}
	if p.timestampMS == 0 {
		p.timestampMS = time.Now().UnixMilli()
	}
	tx, err := BuildShastaWithLifetime(sender, call, [32]byte(id), p.timestampMS, p.lifetimeMS, p.feeLimitSun)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func logSigningInput(t *testing.T, tx *Transaction) {
	t.Helper()
	// Only the inner raw_data is hashed. Bytes contains the outer transaction.
	raw, err := hex.DecodeString(tx.rawHex)
	if err != nil || sha256.Sum256(raw) != tx.Hash {
		t.Fatal("TRON raw_data does not match digest")
	}
	t.Logf("raw_to_sign_hex=%s\nhash_algorithm=SHA-256\nhash=%x", tx.rawHex, tx.Hash)
}

func checkTransaction(t *testing.T, c Call, params shastaParams) {
	t.Helper()
	key, err := secp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	owner := Owner(key.PubKey())
	tx := params.build(t, owner, c)
	logSigningInput(t, tx)
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("signed=%s\nbytes=%x", signed.JSON, signed.Bytes)
	var view struct{ Signature []string }
	if err = json.Unmarshal(signed.JSON, &view); err != nil {
		t.Fatal(err)
	}
	sig, err := hex.DecodeString(view.Signature[0])
	if err != nil || !tx.Verify(sig) || signed.Hash != tx.Hash {
		t.Fatal("signature failed")
	}
	changed := c
	changed.Amount = uint256.NewInt(1)
	if c.Amount.CmpUint64(1) == 0 {
		changed.Amount = uint256.NewInt(2)
	}
	other := params.build(t, owner, changed)
	wrong := params.build(t, Address{19: 9}, c)
	if other.Verify(sig) || wrong.Verify(sig) || tx.Verify(sig[:64]) {
		t.Fatal("accepted invalid signature")
	}
	sig[64] ^= 1
	if tx.Verify(sig) {
		t.Fatal("accepted wrong recovery ID")
	}
}

func TestVectors(t *testing.T) {
	// Build keeps the original synthetic block so editing a Shasta block ID preserves these hashes.
	want := []string{"43c0aa0e54d0b28b9fee2c7eb7c5e43828f26ebd10064336dbd2a1a680ba4af0",
		"b85ff13bdb034963166fbdac8b1580593782ad977903126038b96b7e1e34902d",
		"12b4f53dd33ff7d3ebfafdc40d0ed5f20b883171fedd0f3606005efa0f13cc2e",
		"e44b5d006c00334c243328c9c520b6d39634da64eb65b103241216054b951782",
		"14e73c867e0b51e3277f3d02b40f242c8e8429653edbe65135c639b38750cbcb",
	}
	recipient := Address{19: 2}
	vectors := []Call{
		{Method: Native, To: recipient, Amount: uint256.NewInt(1_000_000)}, // 1 TRX in sun
		{Method: Transfer, Token: Address{19: 3}, To: recipient, Amount: uint256.NewInt(50)},
		{Method: Approve, Token: Address{19: 3}, To: recipient, Amount: uint256.NewInt(50)},
		{Method: TransferFrom, Token: Address{19: 3}, From: Address{19: 4}, To: recipient, Amount: uint256.NewInt(50)},
		{Method: ApproveFrom, Token: Address{19: 3}, From: Address{19: 4}, To: recipient, Amount: uint256.NewInt(50)},
	}

	for i, c := range vectors {
		tx, err := Build(Address{19: 1}, c)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(tx.Hash[:]) != want[i] {
			t.Errorf("%s: unexpected hash %x", c.Method, tx.Hash)
		}
	}
}

// Fixed fingerprints of the original signed envelopes, independent of Shasta inputs.
func TestSignedVectors(t *testing.T) {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	for method, want := range map[Method]string{
		Native:   "813c64632183bda5babdb883d346c8a52cbd2314f0d46490ea7032ed1b77d2e8",
		Transfer: "7cd8f3a3823e9b22dd40011b88c04448c3b2be7d0762593754b479892fb82b16",
	} {
		call := Call{Method: method, Token: Address{19: 3}, To: Address{19: 2}, Amount: uint256.NewInt(50)}
		tx, err := Build(Owner(key.PubKey()), call)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := tx.Sign(key)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(signed.Bytes)
		if hex.EncodeToString(sum[:]) != want {
			t.Errorf("%s: unexpected signed fingerprint %x", method, sum)
		}
	}
}

func TestExternalSignature(t *testing.T) {
	// Paste Base64 DER directly, paste hex, or use "@/absolute/path/to/public.der" or "@.../public.sec".
	const publicKey = ""
	const ownerHex = "0000000000000000000000000000000000000001" // fallback when publicKey is empty
	// Fill only one signature field. Leave both empty to print the raw signing input and digest.
	const signatureHex = "" // R || S || recovery ID
	const signatureDER = "" // Base64, hex or "@/absolute/path/signature.der"
	// Copy the Call and params values from a TestTransactions row to sign that example.
	call := Call{
		Method: Native,
		To:     mustAddress(t, "T9yD14Nj9j7xAB4dbGeiX9h8unkKT76qbH"), // recipient
		Amount: uint256.NewInt(1_000_000),                            // 1 TRX in sun
	}
	params := shastaParams{
		blockIDHex:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
		timestampMS: 1_797_221_454_000, // Unix ms, 0 for now
		lifetimeMS:  60_000,            // ms until expiration
	}

	var sender Address
	var err error
	if publicKey != "" {
		sender, err = shared.LoadOwner(publicKey)
	} else {
		sender, err = ParseAddress(ownerHex)
	}
	if err != nil {
		t.Fatal(err)
	}
	tx := params.build(t, sender, call)
	t.Logf("timestampMS=%v", tx.description["timestamp"])
	t.Logf("owner=%x unsigned=%s", sender, tx.JSON)
	logSigningInput(t, tx)
	if signatureHex == "" && signatureDER == "" {
		t.Skip("placeholder signature")
	}
	sig, err := shared.LoadSignature(sender, tx.Hash, signatureHex, signatureDER)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.WithSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("signed=%s\nbytes=%x", signed.JSON, signed.Bytes)
}

func TestContractAddress(t *testing.T) {
	const base58 = "T9yD14Nj9j7xAB4dbGeiX9h8unkKsN8FyA"
	const full = "410000000000000000000000000000000000000005"
	for _, text := range []string{base58, full, full[2:]} {
		token, err := ParseAddress(text)
		if err != nil || token != (Address{19: 5}) {
			t.Fatalf("%s: %x %v", text, token, err)
		}
		tx, err := Build(Address{19: 1}, Call{Method: Transfer, Token: token, To: Address{19: 2}, Amount: uint256.NewInt(50)})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(tx.JSON, []byte(`"contract_address":"`+full+`"`)) {
			t.Fatal(string(tx.JSON))
		}
	}
	for _, bad := range []string{base58[:33] + "B", "42" + full[2:], "T0"} {
		if _, err := ParseAddress(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
