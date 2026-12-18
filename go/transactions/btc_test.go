package transactions

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"example.com/chainlab/btc"
	"example.com/chainlab/shared"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// Fake outpoints. Enter every amount in satoshis, including change and fee.
// LockTime is a block height or Unix seconds (0 disables it). Sequence is per input.
func btcCases() []btcCase {
	return []btcCase{
		{
			name:   "btc-p2wpkh",
			params: btc.Params{Network: &chaincfg.TestNet4Params, LockTime: 0, FeeSat: 1_000},
			call: btc.Call{
				Inputs: []btc.Input{{
					TxID: "1111111111111111111111111111111111111111111111111111111111111111", Vout: 0,
					Owner: "tb1qnsgsezkjhcrvjn559e0rams0gjcqy7nm8lzs9n", ValueSat: 100_000, Sequence: 0xfffffffd,
				}},
				Outputs: []btc.Output{
					{To: "tb1qj9dhdsvq79fgunjulm6ulpq62jczdgga5rtrvz", ValueSat: 70_000},
					{To: "tb1qnsgsezkjhcrvjn559e0rams0gjcqy7nm8lzs9n", ValueSat: 29_000}, // change
				},
			},
			signers: []btcSigner{{
				publicKey: "02b26e266f604d12933b766326b58ae19790e778543af44f121b843cdffa392d07",
				signature: signature{der: "", hex: ""},
			}},
			broadcast: false,
		},
		{
			name:   "btc-p2sh-p2wpkh",
			params: btc.Params{Network: &chaincfg.TestNet4Params, LockTime: 0, FeeSat: 1_000},
			call: btc.Call{
				Inputs: []btc.Input{{
					TxID: "2222222222222222222222222222222222222222222222222222222222222222", Vout: 1,
					Owner: "2N15GtHG1UocWPjb9oqwTpa92G3QBLTLQj9", ValueSat: 100_000, Sequence: 0xfffffffd,
					// RedeemScript is derived from this input's signer below.
				}},
				Outputs: []btc.Output{
					{To: "tb1qnsgsezkjhcrvjn559e0rams0gjcqy7nm8lzs9n", ValueSat: 70_000},
					{To: "2N15GtHG1UocWPjb9oqwTpa92G3QBLTLQj9", ValueSat: 29_000}, // change
				},
			},
			signers:   []btcSigner{{fixture: bob, signature: signature{signWithFixture: true}}},
			broadcast: false,
		},
	}
}

// Paste a Base64 or hex PSBT. Leave signers empty to inspect any input count.
func rawBTCCases() []btcCase {
	return []btcCase{
		{
			name:      "raw-btc-p2wpkh",
			params:    btc.Params{Network: &chaincfg.TestNet4Params},
			raw:       "cHNidP8BAHECAAAAARERERERERERERERERERERERERERERERERERERERERERAAAAAAD9////AnARAQAAAAAAFgAUkVt2wYDxUo5OXP71z4QaVLAmoR1IcQAAAAAAABYAFJwRDIrSvgbJTpQuXj7uD0SwAnp7AAAAAAABAR+ghgEAAAAAABYAFJwRDIrSvgbJTpQuXj7uD0SwAnp7AQMEAQAAAAAAAA==",
			signers:   []btcSigner{{fixture: alice, signature: signature{signWithFixture: true}}},
			broadcast: false,
		},
		{
			name:   "raw-btc-p2sh-p2wpkh",
			params: btc.Params{Network: &chaincfg.TestNet4Params},
			raw:    "cHNidP8BAHICAAAAASIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAQAAAAD9////AnARAQAAAAAAFgAUkVt2wYDxUo5OXP71z4QaVLAmoR1IcQAAAAAAABepFFXfQ7hVloTMccIdjIhZWeqxpHp2hwAAAAAAAQEgoIYBAAAAAAAXqRRV30O4VZaEzHHCHYyIWVnqsaR6docBAwQBAAAAAQQWABSRW3bBgPFSjk5c/vXPhBpUsCahHQAAAA==",
			signers: []btcSigner{{
				publicKey: "0240ea214394247e2af232064c80636ca0f75d4b2e7b0d8c68261bc12f9bde861a",
				signature: signature{der: "", hex: ""},
			}},
			broadcast: false,
		},
	}
}

type btcSigner struct {
	fixture, publicKey string
	signature          signature
}
type btcCase struct {
	name, raw string
	params    btc.Params
	call      btc.Call
	signers   []btcSigner // One per input, in order. Use {} to skip one.
	broadcast bool
}

func (c btcCase) caseName() string { return c.name }

func (s btcSigner) key(t *testing.T) (*secp.PublicKey, *secp.PrivateKey) {
	t.Helper()
	if s.fixture != "" {
		if s.publicKey != "" {
			t.Fatal("choose a fixture or an external signer")
		}
		key := fixtureKey(t, s.fixture)
		return key.PubKey(), key
	}
	if s.publicKey == "" {
		return nil, nil
	}
	key, err := shared.LoadPublicKey(s.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key, nil
}

func (c btcCase) run(t *testing.T, selected bool) {
	net := c.params.Network
	if net == nil {
		t.Fatal("choose a Bitcoin network")
	}
	var tx *btc.Transaction
	var err error
	if c.raw != "" {
		data, e := decodeRaw(c.raw)
		if e != nil {
			t.Fatal(e)
		}
		tx, err = btc.Decode(data)
	} else {
		for i, in := range c.call.Inputs {
			if i >= len(c.signers) || in.RedeemScript != nil {
				continue
			}
			key, _ := c.signers[i].key(t)
			if key != nil {
				nested, redeem, e := btc.Owner(key, true, net)
				if e != nil {
					t.Fatal(e)
				}
				if in.Owner == nested {
					c.call.Inputs[i].RedeemScript = redeem
				}
			}
		}
		tx, err = btc.Build(c.call, c.params)
	}
	if err != nil {
		t.Fatal(err)
	}
	inputs := tx.Inputs()
	if len(c.signers) == 0 {
		c.signers = make([]btcSigner, len(inputs))
	}
	if len(c.signers) != len(inputs) {
		t.Fatal("supply one signer entry per input")
	}
	packet, err := tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	unsigned := tx.UnsignedTx()
	t.Logf("psbt=%s\nversion=%d lock_time=%d fee_sat=%d", base64.StdEncoding.EncodeToString(packet), unsigned.Version, unsigned.LockTime, tx.FeeSat())
	for i, out := range unsigned.TxOut {
		_, addrs, _, _ := txscript.ExtractPkScriptAddrs(out.PkScript, net)
		t.Logf("output=%d addresses=%v value_sat=%d script=%x", i, addrs, out.Value, out.PkScript)
	}
	complete := true
	for i, in := range inputs {
		prev := unsigned.TxIn[i]
		t.Logf("input=%d outpoint=%s owner=%s value_sat=%d sequence=%d nested=%t\nraw_to_sign_hex=%x\nhash_algorithm=SHA-256d\nsingle_sha256_signer_input_hex=%x\nhash=%x", i, prev.PreviousOutPoint, in.Owner(net), in.ValueSat, prev.Sequence, in.Nested, in.Raw, sha256.Sum256(in.Raw), in.Hash)
		s := c.signers[i]
		pub, key := s.key(t)
		if pub != nil && !in.Matches(pub) {
			t.Fatalf("wrong signer for input %d", i)
		}
		switch {
		case in.Signed:
			if s.signature != (signature{}) {
				t.Fatal("input already signed")
			}
		case s.signature == (signature{}):
			complete = false
			continue
		case s.signature.signWithFixture:
			if key == nil || s.signature.hex != "" || s.signature.der != "" {
				t.Fatal("select a fixture without a pasted signature")
			}
			tx, err = tx.Sign(i, key)
		default:
			recovered, compact, e := shared.LoadSignatureFor(in.Hash, s.signature.hex, s.signature.der, in.Matches)
			if e != nil {
				t.Fatal(e)
			}
			var r, v secp.ModNScalar
			r.SetByteSlice(compact[:32])
			v.SetByteSlice(compact[32:64])
			tx, err = tx.WithSignature(i, recovered, ecdsa.NewSignature(&r, &v).Serialize())
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("input=%d signature_verified=true", i)
	}
	packet, err = tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("bytes=%x\nresult_psbt=%s", packet, base64.StdEncoding.EncodeToString(packet))
	if !complete {
		return
	}
	final, err := tx.Extract()
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := final.Serialize(&wire); err != nil {
		t.Fatal(err)
	}
	id := final.TxHash().String()
	t.Logf("txID=%s wire_hex=%x", id, wire.Bytes())
	if c.broadcast && selected {
		if net != &chaincfg.TestNet4Params {
			t.Fatal("BTC submission only supports testnet4")
		}
		if err := testnet4.submit(wire.Bytes(), id); err != nil {
			t.Fatal(err)
		}
		t.Logf("broadcast_accepted=true txID=%s", id)
	}
}
