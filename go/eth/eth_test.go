package eth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

var recipient = Address{19: 2}
var cases = []Call{
	{Method: Native, To: recipient, Amount: 1_000_000_000_000_000_000}, // 1 ETH in wei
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
			tx, err := Build(owner, c)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := tx.Sign(key)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("hash=%x\n%s\nbytes=%x", tx.Hash, signed.JSON, signed.Bytes)
			var view struct{ Signature string }
			if err = json.Unmarshal(signed.JSON, &view); err != nil {
				t.Fatal(err)
			}
			sig, err := hex.DecodeString(view.Signature)
			if err != nil || !tx.Verify(sig) || signed.Hash != tx.Hash {
				t.Fatal("signature failed")
			}
			changed := c
			changed.Amount++
			other, _ := Build(owner, changed)
			wrong, _ := Build(Address{19: 9}, c)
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
	want := []string{"2d528347e833165d42d61f2772aad8c80e7dfe046e3d074465b8a74e5421a3b0",
		"a7f786278222cccc1b4e0b1c96c6a353f23100124925b843412c7ee41ddc3af1",
		"8a3c00a10e83d1147526943d5d2ab27652e26dc1d1fc63e680555283c47ca5d4",
		"0fa1421549d4072f4e853afdd4bad3eb839a6791076aaea5538b1039d185bbb2",
		"1e915a7f46be38c37c996c9b2112bae164fc2de167d215445a8c47a5eb07f88a",
	}
	for i, c := range cases[:len(want)] {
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
	tx, err := Build(Address(addr), cases[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sign this digest once: %x", tx.Hash)
	if signatureHex == "" {
		t.Skip("placeholder signature")
	}
	sig, err := hex.DecodeString(signatureHex)
	if err != nil || !tx.Verify(sig) {
		t.Fatal("invalid signature")
	}
}

// Public test key and signed bytes from EIP-155.
func TestEIP155(t *testing.T) {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	c := cases[0]
	c.To = Address(bytes.Repeat([]byte{0x35}, 20))
	tx, err := build(Owner(key.PubKey()), c, 1)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(signed.Bytes) != "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83" {
		t.Fatalf("unexpected bytes %x", signed.Bytes)
	}
}
