package transactions

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/shared"
	"example.com/chainlab/tron"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/holiman/uint256"
)

// Fixed inputs independent of both editable utilities.
func TestDecodeTransactions(t *testing.T) {
	key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{0x46}, 32))
	defer key.Zero()
	owner := shared.Owner(key.PubKey())
	call := shared.Call{Method: shared.ApproveFrom, From: shared.Address{4}, Token: shared.Address{3}, To: shared.Address{2}, Amount: new(uint256.Int).SetAllOne()}
	e, err := eth.Build(owner, call)
	if err != nil {
		t.Fatal(err)
	}
	es, err := e.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := tron.Build(owner, call)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := tr.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Raw string `json:"raw_data_hex"`
	}
	if err := json.Unmarshal(tr.JSON, &v); err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(v.Raw)
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range [][]byte{e.Bytes, es.Bytes} {
		tx, sig, err := eth.DecodeSepolia(owner, input)
		if err != nil || !bytes.Equal(tx.JSON, e.JSON) || !bytes.Equal(tx.Bytes, e.Bytes) || tx.Hash != e.Hash ||
			(sig != nil) != bytes.Equal(input, es.Bytes) {
			t.Fatalf("Sepolia round trip: %v", err)
		}
	}
	for _, input := range [][]byte{raw, tr.Bytes, ts.Bytes} {
		tx, sig, err := tron.Decode(owner, input)
		if err != nil || !bytes.Equal(tx.JSON, tr.JSON) || !bytes.Equal(tx.Bytes, tr.Bytes) || tx.Hash != tr.Hash ||
			(sig != nil) != bytes.Equal(input, ts.Bytes) {
			t.Fatalf("TRON round trip: %v", err)
		}
	}
	for _, input := range [][]byte{e.Bytes, es.Bytes, raw, tr.Bytes, ts.Bytes} {
		for _, text := range []string{hex.EncodeToString(input), "0x" + hex.EncodeToString(input), base64.StdEncoding.EncodeToString(input), base64.RawStdEncoding.EncodeToString(input)} {
			got, err := decodeRaw(text)
			if err != nil || !bytes.Equal(got, input) {
				t.Fatalf("decode raw: %v", err)
			}
		}
	}
	for _, view := range []json.RawMessage{e.JSON, tr.JSON} {
		var fields struct {
			Call map[string]string `json:"decoded_call"`
		}
		if err := json.Unmarshal(view, &fields); err != nil || fields.Call["amount_base_units"] != call.Amount.Dec() ||
			fields.Call["spender"] != hex.EncodeToString(call.To[:]) || fields.Call["from"] != hex.EncodeToString(call.From[:]) {
			t.Fatalf("decoded arguments: %s", view)
		}
	}
	wrongChain := bytes.Clone(e.Bytes)
	wrongChain[len(wrongChain)-3] ^= 1
	for _, bad := range [][]byte{nil, wrongChain, append(bytes.Clone(e.Bytes), 0), tr.Bytes, es.Bytes[:len(es.Bytes)-1]} {
		if _, _, err := eth.DecodeSepolia(owner, bad); err == nil {
			t.Fatal("accepted invalid Sepolia input")
		}
	}
	for _, bad := range [][]byte{nil, append(bytes.Clone(raw), 0), ts.Bytes[:len(ts.Bytes)-1], e.Bytes} {
		if _, _, err := tron.Decode(owner, bad); err == nil {
			t.Fatal("accepted invalid TRON input")
		}
	}
	if _, _, err := eth.DecodeSepolia(shared.Address{}, es.Bytes); err == nil {
		t.Fatal("accepted wrong ETH owner")
	}
	for _, input := range [][]byte{raw, tr.Bytes, ts.Bytes} {
		if _, _, err := tron.Decode(shared.Address{}, input); err == nil {
			t.Fatal("accepted wrong TRON owner")
		}
	}
}
