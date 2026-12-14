// Package testnet checks fresh transaction inputs without broadcasting.
// Run check_testnets.py to replace the saved inputs with live node responses.
package testnet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/tron"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestTestnets(t *testing.T) {
	input := struct {
		Block string
		Now   int64
		eth.Params
	}{
		Block:  "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
		Now:    1797221454000,
		Params: eth.Params{Nonce: 24, GasPrice: 1015644, GasLimit: 21000},
	}
	if live := os.Getenv("CHAINLAB_INPUT"); live != "" {
		if err := json.Unmarshal([]byte(live), &input); err != nil {
			t.Fatal(err)
		}
	}
	block, err := hex.DecodeString(input.Block)
	if err != nil || len(block) != 32 {
		t.Fatal("invalid block ID")
	}

	// Public EIP-155 test key. Never fund this account or use it for real funds.
	var secret [32]byte
	for i := range secret {
		secret[i] = 0x46
	}
	key := secp.PrivKeyFromBytes(secret[:])
	defer key.Zero()
	sender := eth.Owner(key.PubKey())
	if hex.EncodeToString(sender[:]) != "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f" {
		t.Fatal("unexpected example account")
	}
	var recipient eth.Address
	for i := range recipient {
		recipient[i] = 0x22
	}

	// One wei on Ethereum and one sun on TRON. Both calls are signed locally.
	call := eth.Call{Method: eth.Native, To: recipient, Amount: 1}
	tx, err := eth.BuildSepolia(sender, call, input.Params)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eth.BuildSepolia(sender, call, eth.Params{}); err == nil {
		t.Fatal("accepted missing gas inputs")
	}

	call.Method = tron.Native
	trx, err := tron.BuildShasta(sender, call, [32]byte(block), input.Now, 0)
	if err != nil {
		t.Fatal(err)
	}
	signedTRX, err := trx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	var view struct {
		Raw struct {
			Ref        string `json:"ref_block_bytes"`
			Hash       string `json:"ref_block_hash"`
			Expiration int64
		} `json:"raw_data"`
	}
	if err := json.Unmarshal(signedTRX.JSON, &view); err != nil {
		t.Fatal(err)
	}
	if view.Raw.Ref != input.Block[12:16] || view.Raw.Hash != input.Block[16:32] || view.Raw.Expiration != input.Now+60000 {
		t.Fatal("wrong TRON reference or expiration")
	}
	if _, err := tron.BuildShasta(sender, call, [32]byte{}, input.Now, 0); err == nil {
		t.Fatal("accepted empty block")
	}

	// Use a placeholder contract to inspect token encoding without executing it.
	token := eth.Call{Method: eth.Transfer, Token: eth.Address{19: 3}, To: recipient, Amount: 50}
	params := input.Params
	params.GasLimit = 100_000 // Example only. The native gas estimate does not cover contract execution.
	erc, err := eth.BuildSepolia(sender, token, params)
	if err != nil {
		t.Fatal(err)
	}
	signedERC, err := erc.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	trc, err := tron.BuildShasta(sender, token, [32]byte(block), input.Now, 100_000_000)
	if err != nil {
		t.Fatal(err)
	}
	signedTRC, err := trc.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tron.BuildShasta(sender, token, [32]byte(block), input.Now, 0); err == nil {
		t.Fatal("accepted missing contract fee cap")
	}

	// Compare fingerprints across languages without printing broadcastable transactions.
	fmt.Printf("signed fingerprints %x %x %x %x\n",
		sha256.Sum256(signed.Bytes), sha256.Sum256(signedTRX.Bytes),
		sha256.Sum256(signedERC.Bytes), sha256.Sum256(signedTRC.Bytes))
}
