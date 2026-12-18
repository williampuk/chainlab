// Package btc builds and inspects offline BIP174 PSBTs for SegWit key spends.
package btc

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type Input struct {
	TxID           string // Display order, 64 hex digits.
	Vout, Sequence uint32
	ValueSat       int64
	Owner          string
	RedeemScript   []byte // Only for P2SH-P2WPKH.
}

type Output struct {
	To       string
	ValueSat int64
}

type Call struct {
	Inputs  []Input
	Outputs []Output // Include change explicitly.
}

type Params struct {
	Network  *chaincfg.Params
	LockTime uint32
	FeeSat   int64 // Must match inputs minus outputs.
}

type Transaction struct {
	packet *psbt.Packet
	inputs []SigningInput
	feeSat int64
}

// Owner returns the address and any required redeem script for a compressed key.
func Owner(key *secp.PublicKey, nested bool, net *chaincfg.Params) (string, []byte, error) {
	if key == nil || net == nil {
		return "", nil, errors.New("missing key or network")
	}
	w, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(key.SerializeCompressed()), net)
	if err != nil {
		return "", nil, err
	}
	if !nested {
		return w.EncodeAddress(), nil, nil
	}
	redeem, err := txscript.PayToAddrScript(w)
	if err != nil {
		return "", nil, err
	}
	a, err := btcutil.NewAddressScriptHash(redeem, net)
	if err != nil {
		return "", nil, err
	}
	return a.EncodeAddress(), redeem, nil
}

func script(addr string, net *chaincfg.Params) ([]byte, error) {
	a, err := btcutil.DecodeAddress(addr, net)
	if err != nil || !a.IsForNet(net) {
		return nil, fmt.Errorf("invalid %s address %q", net.Name, addr)
	}
	if _, ok := a.(*btcutil.AddressPubKey); ok {
		return nil, errors.New("expected address, got public key")
	}
	return txscript.PayToAddrScript(a)
}

func Build(call Call, params Params) (*Transaction, error) {
	if params.Network == nil {
		return nil, errors.New("missing network")
	}
	tx := wire.NewMsgTx(2)
	tx.LockTime = params.LockTime
	inputs := make([]psbt.PInput, len(call.Inputs))
	for i, in := range call.Inputs {
		id, err := chainhash.NewHashFromStr(in.TxID)
		if err != nil || len(in.TxID) != 64 {
			return nil, fmt.Errorf("invalid input %d txid", i)
		}
		pk, err := script(in.Owner, params.Network)
		if err != nil {
			return nil, err
		}
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: *id, Index: in.Vout}, Sequence: in.Sequence})
		inputs[i] = psbt.PInput{WitnessUtxo: wire.NewTxOut(in.ValueSat, pk), RedeemScript: bytes.Clone(in.RedeemScript), SighashType: txscript.SigHashAll}
	}
	for _, out := range call.Outputs {
		pk, err := script(out.To, params.Network)
		if err != nil {
			return nil, err
		}
		if out.ValueSat <= 0 {
			return nil, errors.New("payment must be positive")
		}
		tx.AddTxOut(wire.NewTxOut(out.ValueSat, pk))
	}
	p, err := psbt.NewFromUnsignedTx(tx)
	if err != nil {
		return nil, err
	}
	p.Inputs = inputs
	result, err := inspect(p)
	if err != nil {
		return nil, err
	}
	if result.feeSat != params.FeeSat {
		return nil, fmt.Errorf("actual fee %d sat differs from requested %d sat, check change", result.feeSat, params.FeeSat)
	}
	return result, nil
}

// Decode verifies any partial signatures already present.
func Decode(data []byte) (*Transaction, error) {
	r := bytes.NewReader(data)
	p, err := psbt.NewFromRawBytes(r, false)
	if err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing PSBT data")
	}
	// btcd treats an explicit zero sighash as absent when reserializing.
	// Reject dropped fields while allowing PSBT keys to appear in any order.
	var encoded bytes.Buffer
	if err := p.Serialize(&encoded); err != nil {
		return nil, err
	}
	if encoded.Len() != len(data) {
		return nil, errors.New("lossy PSBT decoding")
	}
	seen := map[string]bool{"\x00": true}
	for _, field := range p.Unknowns {
		if seen[string(field.Key)] {
			return nil, errors.New("duplicate PSBT global field")
		}
		seen[string(field.Key)] = true
		if field.Key[0] == 0xfb && (len(field.Key) != 1 || !bytes.Equal(field.Value, []byte{0, 0, 0, 0})) {
			return nil, errors.New("expected PSBT v0")
		}
	}
	return inspect(p)
}

func inspect(p *psbt.Packet) (*Transaction, error) {
	tx := p.UnsignedTx
	if len(tx.TxIn) == 0 || len(tx.TxOut) == 0 {
		return nil, errors.New("expected inputs and outputs")
	}
	prev := make(map[wire.OutPoint]*wire.TxOut)
	var total int64
	for i, in := range tx.TxIn {
		op := in.PreviousOutPoint
		if prev[op] != nil || (op.Hash == (chainhash.Hash{}) && op.Index == wire.MaxPrevOutIndex) {
			return nil, errors.New("duplicate or null outpoint")
		}
		meta := &p.Inputs[i]
		u := meta.WitnessUtxo
		if u == nil || u.Value <= 0 || u.Value > btcutil.MaxSatoshi-total {
			return nil, fmt.Errorf("input %d requires a valid witness UTXO", i)
		}
		if parent := meta.NonWitnessUtxo; parent != nil {
			if parent.TxHash() != op.Hash || uint64(op.Index) >= uint64(len(parent.TxOut)) {
				return nil, errors.New("wrong previous transaction")
			}
			out := parent.TxOut[op.Index]
			if out.Value != u.Value || !bytes.Equal(out.PkScript, u.PkScript) {
				return nil, errors.New("conflicting UTXOs")
			}
		}
		prev[op] = u
		total += u.Value
	}
	for _, out := range tx.TxOut {
		if out.Value < 0 || out.Value > total {
			return nil, errors.New("invalid output amount or insufficient inputs")
		}
		total -= out.Value
	}
	hashes := txscript.NewTxSigHashes(tx, txscript.NewMultiPrevOutFetcher(prev))
	result := &Transaction{packet: p, feeSat: total}
	for i := range tx.TxIn {
		input, err := signingInput(p, i, hashes)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		result.inputs = append(result.inputs, input)
	}
	return result, nil
}

func (t *Transaction) FeeSat() int64           { return t.feeSat }
func (t *Transaction) UnsignedTx() *wire.MsgTx { return t.packet.UnsignedTx.Copy() }
func (t *Transaction) Bytes() ([]byte, error) {
	var buf bytes.Buffer
	err := t.packet.Serialize(&buf)
	return buf.Bytes(), err
}
