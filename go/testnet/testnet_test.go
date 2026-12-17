// Package testnet checks fresh transaction inputs without broadcasting.
// Run check_testnets.py to replace the saved inputs with live node responses.
package testnet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/tron"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/holiman/uint256"
)

func TestTestnets(t *testing.T) {
	// Compare fingerprints across languages without printing broadcastable transactions.
	fmt.Printf("signed fingerprints %x %x %x %x\n",
		sepoliaETH(t), shastaTRX(t), sepoliaERC20(t), shastaTRC20(t))
}

func TestPublicExampleAccount(t *testing.T) {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	sender := eth.Owner(key.PubKey())
	if hex.EncodeToString(sender[:]) != "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f" {
		t.Fatal("unexpected example account")
	}
}

// Each example uses the public EIP-155 test key. Never fund that account.
func sepoliaETH(t *testing.T) [32]byte {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	sender := eth.Owner(key.PubKey())
	call := eth.Call{
		Method: eth.Native,
		To:     eth.Address(bytes.Repeat([]byte{0x22}, 20)),
		Amount: uint256.NewInt(1), // wei
	}
	params := eth.Params{Nonce: 24, GasPrice: 1_015_644, GasLimit: 21_000}
	applyLiveInputs(t, &params)
	tx, err := eth.BuildSepolia(sender, call, params)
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
	return sha256.Sum256(signed.Bytes)
}

func shastaTRX(t *testing.T) [32]byte {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	sender := tron.Owner(key.PubKey())
	call := tron.Call{
		Method: tron.Native,
		To:     tron.Address(bytes.Repeat([]byte{0x22}, 20)),
		Amount: uint256.NewInt(1), // sun
	}
	input := shastaInput{
		Block: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
		Now:   1_797_221_454_000, // Unix ms
	}
	const lifetimeMS = 60_000
	applyLiveInputs(t, &input)
	tx, err := tron.BuildShastaWithLifetime(sender, call, input.blockID(t), input.Now, lifetimeMS, 0)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.Sign(key)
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
	if err := json.Unmarshal(signed.JSON, &view); err != nil {
		t.Fatal(err)
	}
	if view.Raw.Ref != input.Block[12:16] || view.Raw.Hash != input.Block[16:32] || view.Raw.Expiration != input.Now+lifetimeMS {
		t.Fatal("wrong TRON reference or expiration")
	}
	if _, err := tron.BuildShasta(sender, call, [32]byte{}, input.Now, 0); err == nil {
		t.Fatal("accepted empty block")
	}
	return sha256.Sum256(signed.Bytes)
}

func sepoliaERC20(t *testing.T) [32]byte {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	sender := eth.Owner(key.PubKey())
	call := eth.Call{
		Method: eth.Transfer,
		Token:  eth.Address{19: 3}, // placeholder contract
		To:     eth.Address(bytes.Repeat([]byte{0x22}, 20)),
		Amount: uint256.MustFromDecimal("50"), // token base units
	}
	params := eth.Params{Nonce: 24, GasPrice: 1_015_644}
	applyLiveInputs(t, &params)
	params.GasLimit = 100_000 // The live gas estimate only covers the native transfer.
	tx, err := eth.BuildSepolia(sender, call, params)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(signed.Bytes)
}

func shastaTRC20(t *testing.T) [32]byte {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	sender := tron.Owner(key.PubKey())
	call := tron.Call{
		Method: tron.Transfer,
		Token:  tron.Address{19: 3}, // placeholder contract
		To:     tron.Address(bytes.Repeat([]byte{0x22}, 20)),
		Amount: uint256.MustFromDecimal("50"), // token base units
	}
	input := shastaInput{
		Block: "00000000043abff231f2e61d004ced4dbfae46827ffbc173d814f26871852565",
		Now:   1_797_221_454_000, // Unix ms
	}
	const lifetimeMS = 60_000
	const feeLimitSun = 100_000_000
	applyLiveInputs(t, &input)
	block := input.blockID(t)
	tx, err := tron.BuildShastaWithLifetime(sender, call, block, input.Now, lifetimeMS, feeLimitSun)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tx.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tron.BuildShasta(sender, call, block, input.Now, 0); err == nil {
		t.Fatal("accepted missing contract fee cap")
	}
	return sha256.Sum256(signed.Bytes)
}

type shastaInput struct {
	Block string
	Now   int64
}

func (input shastaInput) blockID(t *testing.T) [32]byte {
	t.Helper()
	block, err := hex.DecodeString(input.Block)
	if err != nil || len(block) != 32 {
		t.Fatal("invalid block ID")
	}
	return [32]byte(block)
}

func applyLiveInputs(t *testing.T, input any) {
	t.Helper()
	if live := os.Getenv("CHAINLAB_INPUT"); live != "" {
		if err := json.Unmarshal([]byte(live), input); err != nil {
			t.Fatal(err)
		}
	}
}
