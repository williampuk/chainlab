package btc_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"example.com/chainlab/btc"
	"example.com/chainlab/shared"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// BIP143 native P2WPKH example. The first UTXO is replaced with a nested
// key spend, which does not change the second input's signing digest.
func TestBIP143(t *testing.T) {
	data, err := base64.StdEncoding.DecodeString("cHNidP8BAKABAAAAAv/394gagJmvppQNQtHn9jYr7DgXHqPt9DNUHbTkrZafAAAAAADu////71HhuATMidGC0nllXDqonoFbGzCf4ofZsrVdV7kOxooBAAAAAP////8CICyyBgAAAAAZdqkUgoCzffN425n2b4XJWng6dqx6bVmIrJCTUQ0AAAAAGXapFDveQtvufk2+aiGy1Qzi8BZ/qoFZiKwRAAAAAAEBIEC+QCUAAAAAF6kUVd9DuFWWhMxxwh2MiFlZ6rGkenaHAQQWABSRW3bBgPFSjk5c/vXPhBpUsCahHQABAR8ARsMjAAAAABYAFB0PFyoOy0iu4b4fJofSljrjP3GhAAAA")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := btc.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	in := tx.Inputs()[1]
	if hex.EncodeToString(in.Hash[:]) != "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670" {
		t.Fatalf("wrong BIP143 hash %x", in.Hash)
	}
	pub, err := shared.LoadPublicKey("025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357")
	if err != nil {
		t.Fatal(err)
	}
	der, _ := hex.DecodeString("304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee")
	signed, err := tx.WithSignature(1, pub, der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signed.WithSignature(1, pub, der); err == nil {
		t.Fatal("replaced existing signature")
	}
	if _, err := signed.Extract(); err == nil {
		t.Fatal("extracted incomplete PSBT")
	}
	if _, err := tx.WithSignature(0, pub, der); err == nil {
		t.Fatal("accepted wrong key")
	}
	for _, mutate := range []func(*psbt.Packet){
		func(p *psbt.Packet) { p.Inputs[0].RedeemScript = nil },
		func(p *psbt.Packet) { p.Inputs[0].RedeemScript[2] ^= 1 },
		func(p *psbt.Packet) { p.Inputs[1].WitnessUtxo = nil },
		func(p *psbt.Packet) { p.Inputs[1].WitnessUtxo.PkScript[0] = txscript.OP_1 },
		func(p *psbt.Packet) { p.Inputs[1].SighashType = txscript.SigHashSingle },
		func(p *psbt.Packet) { p.UnsignedTx.TxOut[0].Value++ },
		func(p *psbt.Packet) { p.Inputs[1].WitnessUtxo.Value++ },
	} {
		b, err := signed.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		p, err := psbt.NewFromRawBytes(bytes.NewReader(b), false)
		if err != nil {
			t.Fatal(err)
		}
		mutate(p)
		var buf bytes.Buffer
		if err := p.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		if _, err := btc.Decode(buf.Bytes()); err == nil {
			t.Fatal("accepted modified PSBT")
		}
	}
}

func TestMixedInputs(t *testing.T) {
	net := &chaincfg.TestNet4Params
	params := btc.Params{Network: net, LockTime: 900_000, FeeSat: 800}
	var keys []*secp.PrivateKey
	var call btc.Call
	for i := range 2 {
		key := secp.PrivKeyFromBytes(bytes.Repeat([]byte{byte(i + 1)}, 32))
		keys = append(keys, key)
		a, r, err := btc.Owner(key.PubKey(), i == 1, net)
		if err != nil {
			t.Fatal(err)
		}
		call.Inputs = append(call.Inputs, btc.Input{TxID: strings.Repeat("ab", 32), Vout: uint32(i), Sequence: 0xfffffffd, ValueSat: 50_000, Owner: a, RedeemScript: r})
	}
	call.Outputs = []btc.Output{{To: "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", ValueSat: 99_200}}
	tx, err := btc.Build(call, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Sign(0, keys[1]); err == nil {
		t.Fatal("accepted wrong key")
	}
	for i, key := range keys {
		next, err := tx.Sign(i, key)
		if err != nil || tx.Inputs()[i].Signed {
			t.Fatalf("sign: %v", err)
		}
		data, err := next.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		tx, err = btc.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
	}
	final, err := tx.Extract()
	if err != nil {
		t.Fatal(err)
	}
	if final.WitnessHash().String() != "1ca6d4d0ea955ea0eeb876924074a503fba35d2dc7ab612b6266541773a360bb" {
		t.Errorf("wtxid %s", final.WitnessHash())
	}
	data, err := tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	p, err := psbt.NewFromRawBytes(bytes.NewReader(data), false)
	if err != nil {
		t.Fatal(err)
	}
	prev := map[wire.OutPoint]*wire.TxOut{}
	for i, in := range final.TxIn {
		prev[in.PreviousOutPoint] = p.Inputs[i].WitnessUtxo
	}
	fetch := txscript.NewMultiPrevOutFetcher(prev)
	hashes := txscript.NewTxSigHashes(final, fetch)
	for i, meta := range p.Inputs {
		out := meta.WitnessUtxo
		vm, err := txscript.NewEngine(out.PkScript, final, i, txscript.StandardVerifyFlags, nil, hashes, out.Value, fetch)
		if err != nil {
			t.Fatal(err)
		}
		if err := vm.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	for _, mutate := range []func(*btc.Call){
		func(c *btc.Call) { c.Inputs[0].Owner = c.Outputs[0].To },
		func(c *btc.Call) { c.Inputs[1].Vout = 0 },
		func(c *btc.Call) { c.Outputs[0].ValueSat-- },
		func(c *btc.Call) { c.Outputs[0].ValueSat = 100_001 },
		func(c *btc.Call) { c.Outputs[0].To = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT" },
	} {
		c := btc.Call{Inputs: append([]btc.Input(nil), call.Inputs...), Outputs: append([]btc.Output(nil), call.Outputs...)}
		mutate(&c)
		if _, err := btc.Build(c, params); err == nil {
			t.Fatal("accepted invalid call")
		}
	}
}
