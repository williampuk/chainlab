package shared_test

import (
	"bytes"
	"math"
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/shared"
	"example.com/chainlab/tron"
	"github.com/holiman/uint256"
)

// Fixed ABI vectors, independent of the editable transaction examples.
func TestTokenAmount(t *testing.T) {
	for _, method := range []shared.Method{shared.Transfer, shared.Approve, shared.TransferFrom, shared.ApproveFrom} {
		for _, input := range []string{
			"0",
			"1606938044258990275541962092341162602522202993782792835301426",                  // 2^200 + 50
			"115792089237316195423570985008687907853269984665640564039457584007913129639935", // 2^256 - 1
		} {
			call := shared.Call{
				Method: method, Token: shared.Address{19: 3}, From: shared.Address{19: 4},
				To: shared.Address{19: 2}, Amount: uint256.MustFromDecimal(input),
			}
			data, err := call.Calldata()
			if err != nil {
				t.Fatal(err)
			}
			word := call.Amount.Bytes32()
			if !bytes.HasSuffix(data, word[:]) {
				t.Fatalf("%s: wrong amount for %s: %x", method, input, data)
			}
			erc, err := eth.Build(eth.Address{19: 1}, call)
			if err != nil {
				t.Fatal(err)
			}
			trc, err := tron.Build(tron.Address{19: 1}, call)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(erc.Bytes, data) || !bytes.Contains(trc.Bytes, data) {
				t.Fatalf("%s: missing calldata for %s", method, input)
			}
		}
	}
}

func TestInvalidTokenAmount(t *testing.T) {
	if _, err := (shared.Call{Method: shared.Approve}).Calldata(); err == nil {
		t.Fatal("accepted missing token amount")
	}
	for _, input := range []string{"-1", "115792089237316195423570985008687907853269984665640564039457584007913129639936"} {
		if _, err := uint256.FromDecimal(input); err == nil {
			t.Fatalf("accepted out-of-range amount %s", input)
		}
	}
}

func TestNativeAmount(t *testing.T) {
	for _, amount := range []*uint256.Int{nil, uint256.NewInt(0)} {
		if _, err := eth.Build(eth.Address{}, eth.Call{Method: eth.Native, Amount: amount}); err == nil {
			t.Fatal("accepted missing or zero wei")
		}
		if _, err := tron.Build(tron.Address{}, tron.Call{Method: tron.Native, Amount: amount}); err == nil {
			t.Fatal("accepted missing or zero sun")
		}
	}
	if _, err := tron.Build(tron.Address{}, tron.Call{Method: tron.Native, Amount: uint256.NewInt(math.MaxInt64)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tron.Build(tron.Address{}, tron.Call{Method: tron.Native, Amount: uint256.NewInt(math.MaxInt64 + 1)}); err == nil {
		t.Fatal("accepted overflowing sun")
	}
	tx, err := eth.Build(eth.Address{}, eth.Call{Method: eth.Native, Amount: new(uint256.Int).SetAllOne()})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(tx.Bytes, bytes.Repeat([]byte{0xff}, 32)) {
		t.Fatal("truncated wei")
	}
}
