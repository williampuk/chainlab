package tron

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Paste the full Shasta blockID here. This historical example is expired.
// Keep these inputs unchanged between printing a digest and verifying its signature.
const (
	blockIDHex  = "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565"
	timestampMS = 1_797_221_454_000 // Unix milliseconds. Set to 0 for the current time.
	lifetimeMS  = 60_000            // Milliseconds until expiration
	feeLimitSun = 100_000_000       // Only used for contract calls
)

// Read the clock once so every build in this run uses the same timestamp.
var startMS = time.Now().UnixMilli()

func fixtureTransaction(t *testing.T, owner Address, call Call) *Transaction {
	t.Helper()
	// Each pair of hex digits represents one byte. BuildShasta extracts the
	// block reference from the resulting 32 bytes.
	id, err := hex.DecodeString(blockIDHex)
	if err != nil || len(id) != 32 {
		t.Fatal("blockIDHex must contain exactly 64 hex digits without 0x")
	}
	now := int64(timestampMS)
	if now == 0 {
		now = startMS
	}
	tx, err := BuildShastaWithLifetime(owner, call, [32]byte(id), now, lifetimeMS, feeLimitSun)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

var recipient = Address{19: 2}
var cases = []Call{
	{Method: Native, To: recipient, Amount: 1_000_000}, // 1 TRX in sun
	{Method: Transfer, Token: Address{19: 3}, To: recipient, Amount: 50},
	{Method: Approve, Token: Address{19: 3}, To: recipient, Amount: 50},
	{Method: TransferFrom, Token: Address{19: 3}, From: Address{19: 4}, To: recipient, Amount: 50},
	{Method: ApproveFrom, Token: Address{19: 3}, From: Address{19: 4}, To: recipient, Amount: 50},
}

func TestTransactions(t *testing.T) {
	key, err := secp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	owner := Owner(key.PubKey())
	for _, c := range cases {
		t.Run(string(c.Method), func(t *testing.T) {
			tx := fixtureTransaction(t, owner, c)
			signed, err := tx.Sign(key)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("hash=%x\n%s\nbytes=%x", tx.Hash, signed.JSON, signed.Bytes)
			var view struct{ Signature []string }
			if err = json.Unmarshal(signed.JSON, &view); err != nil {
				t.Fatal(err)
			}
			sig, err := hex.DecodeString(view.Signature[0])
			if err != nil || !tx.Verify(sig) || signed.Hash != tx.Hash {
				t.Fatal("signature failed")
			}
			changed := c
			changed.Amount++
			other := fixtureTransaction(t, owner, changed)
			wrong := fixtureTransaction(t, Address{19: 9}, c)
			if other.Verify(sig) || wrong.Verify(sig) || tx.Verify(sig[:64]) {
				t.Fatal("accepted invalid signature")
			}
			sig[64] ^= 1
			if tx.Verify(sig) {
				t.Fatal("accepted wrong recovery ID")
			}
		})
	}
}

func TestVectors(t *testing.T) {
	// Build keeps the original synthetic block so editing blockIDHex preserves these hashes.
	want := []string{"43c0aa0e54d0b28b9fee2c7eb7c5e43828f26ebd10064336dbd2a1a680ba4af0",
		"b85ff13bdb034963166fbdac8b1580593782ad977903126038b96b7e1e34902d",
		"12b4f53dd33ff7d3ebfafdc40d0ed5f20b883171fedd0f3606005efa0f13cc2e",
		"e44b5d006c00334c243328c9c520b6d39634da64eb65b103241216054b951782",
		"14e73c867e0b51e3277f3d02b40f242c8e8429653edbe65135c639b38750cbcb",
	}
	recipient := Address{19: 2}
	vectors := []Call{
		{Method: Native, To: recipient, Amount: 1_000_000}, // 1 TRX in sun
		{Method: Transfer, Token: Address{19: 3}, To: recipient, Amount: 50},
		{Method: Approve, Token: Address{19: 3}, To: recipient, Amount: 50},
		{Method: TransferFrom, Token: Address{19: 3}, From: Address{19: 4}, To: recipient, Amount: 50},
		{Method: ApproveFrom, Token: Address{19: 3}, From: Address{19: 4}, To: recipient, Amount: 50},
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

func TestExternalSignature(t *testing.T) {
	const ownerHex = "0000000000000000000000000000000000000001" // replace with your 20 bytes
	const signatureHex = ""                                     // paste R || S || recovery ID here
	addr, err := hex.DecodeString(ownerHex)
	if err != nil || len(addr) != 20 {
		t.Fatal("invalid owner")
	}
	tx := fixtureTransaction(t, Address(addr), cases[0])
	t.Logf("timestampMS=%v", tx.description["timestamp"])
	t.Logf("sign this digest once: %x", tx.Hash)
	if signatureHex == "" {
		t.Skip("placeholder signature")
	}
	sig, err := hex.DecodeString(signatureHex)
	if err != nil || !tx.Verify(sig) {
		t.Fatal("invalid signature")
	}
}
