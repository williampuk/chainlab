package eth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"example.com/chainlab/shared"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/holiman/uint256"
)

// Copy a row to add another transaction, including another call to the same method.
// Use 0x + 40 hex digits for addresses.
func TestTransactions(t *testing.T) {
	cases := []struct {
		name   string
		call   Call
		params Params
	}{
		{
			name: "native",
			call: Call{
				Method: Native,
				To:     mustAddress(t, "0x0000000000000000000000000000000000000002"), // recipient
				Amount: uint256.NewInt(1_000_000_000_000_000_000),                    // 1 ETH in wei
			},
			params: Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 21_000}, // gas price in wei
		},
		{
			name: "transfer",
			call: Call{
				Method: Transfer,
				Token:  mustAddress(t, "0x0000000000000000000000000000000000000003"),
				To:     mustAddress(t, "0x0000000000000000000000000000000000000002"), // recipient
				Amount: uint256.MustFromDecimal("50"),                                // token base units
			},
			params: Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},
		{
			name: "approve",
			call: Call{
				Method: Approve,
				Token:  mustAddress(t, "0x0000000000000000000000000000000000000003"),
				To:     mustAddress(t, "0x0000000000000000000000000000000000000002"), // spender
				Amount: uint256.MustFromDecimal("50"),                                // token base units
			},
			params: Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},
		{
			name: "transferFrom",
			call: Call{
				Method: TransferFrom,
				Token:  mustAddress(t, "0x0000000000000000000000000000000000000003"),
				From:   mustAddress(t, "0x0000000000000000000000000000000000000004"),
				To:     mustAddress(t, "0x0000000000000000000000000000000000000002"), // recipient
				Amount: uint256.MustFromDecimal("50"),                                // token base units
			},
			params: Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
		},
		{
			name: "approveFrom",
			call: Call{
				Method: ApproveFrom,
				Token:  mustAddress(t, "0x0000000000000000000000000000000000000003"),
				From:   mustAddress(t, "0x0000000000000000000000000000000000000004"),
				To:     mustAddress(t, "0x0000000000000000000000000000000000000002"), // spender
				Amount: uint256.MustFromDecimal("50"),                                // token base units
			},
			params: Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 100_000}, // gas price in wei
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

func logSigningInput(t *testing.T, tx *Transaction) {
	t.Helper()
	// Before signing, Bytes is the EIP-155 RLP payload.
	if [32]byte(shared.Keccak(tx.Bytes)) != tx.Hash {
		t.Fatal("EIP-155 signing payload does not match digest")
	}
	t.Logf("raw_to_sign_hex=%x\nhash_algorithm=Keccak-256\nhash=%x", tx.Bytes, tx.Hash)
}

func checkTransaction(t *testing.T, c Call, params Params) {
	t.Helper()
	key, err := secp.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	owner := Owner(key.PubKey())
	build := func(sender Address, call Call) *Transaction {
		t.Helper()
		tx, err := BuildSepolia(sender, call, params)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := build(owner, c)
	logSigningInput(t, tx)
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("signed=%s\nbytes=%x", signed.JSON, signed.Bytes)
	var view struct{ Signature string }
	if err = json.Unmarshal(signed.JSON, &view); err != nil {
		t.Fatal(err)
	}
	sig, err := hex.DecodeString(view.Signature)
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
	want := []string{"2d528347e833165d42d61f2772aad8c80e7dfe046e3d074465b8a74e5421a3b0",
		"a7f786278222cccc1b4e0b1c96c6a353f23100124925b843412c7ee41ddc3af1",
		"8a3c00a10e83d1147526943d5d2ab27652e26dc1d1fc63e680555283c47ca5d4",
		"0fa1421549d4072f4e853afdd4bad3eb839a6791076aaea5538b1039d185bbb2",
		"1e915a7f46be38c37c996c9b2112bae164fc2de167d215445a8c47a5eb07f88a",
	}
	recipient := Address{19: 2}
	vectors := []Call{
		{Method: Native, To: recipient, Amount: uint256.NewInt(1_000_000_000_000_000_000)}, // 1 ETH in wei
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
		if [32]byte(shared.Keccak(tx.Bytes)) != tx.Hash {
			t.Errorf("%s: unsigned bytes do not match signing digest", c.Method)
		}
		if hex.EncodeToString(tx.Hash[:]) != want[i] {
			t.Errorf("%s: unexpected hash %x", c.Method, tx.Hash)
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
		To:     mustAddress(t, "0x0000000000000000000000000000000000000002"), // recipient
		Amount: uint256.NewInt(1_000_000_000_000_000_000),                    // 1 ETH in wei
	}
	params := Params{Nonce: 9, GasPrice: 20_000_000_000, GasLimit: 21_000} // gas price in wei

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
	tx, err := BuildSepolia(sender, call, params)
	if err != nil {
		t.Fatal(err)
	}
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

// Public test key and signed bytes from EIP-155.
func TestEIP155(t *testing.T) {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	c := Call{Method: Native, Amount: uint256.NewInt(1_000_000_000_000_000_000)}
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

func TestContractAddress(t *testing.T) {
	const raw = "1234567890abcdef1234567890abcdef12345678"
	for _, text := range []string{raw, "0x" + raw} {
		token, err := ParseAddress(text)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := Build(Address{19: 1}, Call{Method: Transfer, Token: token, To: Address{19: 2}, Amount: uint256.NewInt(50)})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(tx.JSON, []byte(`"to":"`+raw+`"`)) {
			t.Fatal(string(tx.JSON))
		}
	}
	for _, bad := range []string{"0x1234", "41" + raw, "z" + raw[1:]} {
		if _, err := ParseAddress(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
