package tron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/holiman/uint256"
)

func checkTransaction(t *testing.T, c Call) {
	t.Helper()
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	owner := Owner(key.PubKey())
	build := func(sender Address, call Call) *Transaction {
		t.Helper()
		tx, err := Build(sender, call)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := build(owner, c)
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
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
	other := build(owner, changed)
	wrong := build(Address{19: 9}, c)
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
		checkTransaction(t, c)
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
