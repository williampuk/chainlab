package btc

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

type SigningInput struct {
	ValueSat       int64
	Nested, Signed bool
	KeyHash        [20]byte
	Raw            []byte
	Hash           [32]byte
}

func (t *Transaction) Inputs() []SigningInput {
	out := append([]SigningInput(nil), t.inputs...)
	for i := range out {
		out[i].Raw = bytes.Clone(out[i].Raw)
	}
	return out
}

func (s SigningInput) Owner(net *chaincfg.Params) string {
	w, _ := btcutil.NewAddressWitnessPubKeyHash(s.KeyHash[:], net)
	if !s.Nested {
		return w.EncodeAddress()
	}
	redeem, _ := txscript.PayToAddrScript(w)
	a, _ := btcutil.NewAddressScriptHash(redeem, net)
	return a.EncodeAddress()
}

func signingInput(p *psbt.Packet, i int, hashes *txscript.TxSigHashes) (SigningInput, error) {
	m := p.Inputs[i]
	var s SigningInput
	if m.SighashType != 0 && m.SighashType != txscript.SigHashAll {
		return s, errors.New("only SIGHASH_ALL is supported")
	}
	if m.FinalScriptSig != nil || m.FinalScriptWitness != nil || m.WitnessScript != nil ||
		len(m.PartialSigs) > 1 || m.TaprootKeySpendSig != nil || len(m.TaprootScriptSpendSig) > 0 {
		return s, errors.New("expected unfinalized single-key SegWit v0 input")
	}
	program := m.WitnessUtxo.PkScript
	if txscript.IsPayToScriptHash(program) {
		if !bytes.Equal(btcutil.Hash160(m.RedeemScript), program[2:22]) {
			return s, errors.New("missing or mismatched redeem script")
		}
		s.Nested = true
		program = m.RedeemScript
	} else if m.RedeemScript != nil {
		return s, errors.New("unexpected redeem script")
	}
	if !txscript.IsPayToWitnessPubKeyHash(program) {
		return s, errors.New("expected P2WPKH or P2SH-P2WPKH")
	}
	s.KeyHash = [20]byte(program[2:])
	s.ValueSat = m.WitnessUtxo.Value
	tx := p.UnsignedTx
	// btcd exposes the BIP143 digest but not its preimage. Reuse its cached
	// component hashes and check the serialization against CalcWitnessSigHash.
	in := tx.TxIn[i]
	var raw bytes.Buffer
	le := binary.LittleEndian
	binary.Write(&raw, le, tx.Version)
	raw.Write(hashes.HashPrevOutsV0[:])
	raw.Write(hashes.HashSequenceV0[:])
	wire.WriteOutPoint(&raw, 0, 0, &in.PreviousOutPoint)
	code, err := txscript.NewScriptBuilder().
		AddOp(txscript.OP_DUP).AddOp(txscript.OP_HASH160).AddData(s.KeyHash[:]).
		AddOp(txscript.OP_EQUALVERIFY).AddOp(txscript.OP_CHECKSIG).Script()
	if err != nil {
		return s, err
	}
	wire.WriteVarBytes(&raw, 0, code)
	binary.Write(&raw, le, s.ValueSat)
	binary.Write(&raw, le, in.Sequence)
	raw.Write(hashes.HashOutputsV0[:])
	binary.Write(&raw, le, tx.LockTime)
	binary.Write(&raw, le, uint32(txscript.SigHashAll))
	s.Raw = raw.Bytes()
	s.Hash = chainhash.DoubleHashH(s.Raw)
	digest, err := txscript.CalcWitnessSigHash(program, hashes, txscript.SigHashAll, tx, i, s.ValueSat)
	if err != nil || !bytes.Equal(digest, s.Hash[:]) {
		return s, errors.New("BIP143 preimage mismatch")
	}
	if len(m.PartialSigs) == 1 {
		sig := m.PartialSigs[0]
		if len(sig.Signature) < 2 || sig.Signature[len(sig.Signature)-1] != byte(txscript.SigHashAll) || !s.Verify(sig.PubKey, sig.Signature[:len(sig.Signature)-1]) {
			return s, errors.New("invalid embedded signature")
		}
		s.Signed = true
	}
	return s, nil
}

// Matches binds a compressed key to the verified witness program.
func (s SigningInput) Matches(key *secp.PublicKey) bool {
	return key != nil && bytes.Equal(btcutil.Hash160(key.SerializeCompressed()), s.KeyHash[:])
}

// Verify checks a compressed public key and low-S DER without a sighash byte.
func (s SigningInput) Verify(pub, der []byte) bool {
	if len(pub) != 33 {
		return false
	}
	key, err := secp.ParsePubKey(pub)
	if err != nil || !s.Matches(key) {
		return false
	}
	sig, err := ecdsa.ParseDERSignature(der)
	return err == nil && bytes.Equal(sig.Serialize(), der) && sig.Verify(s.Hash[:], key)
}

func (t *Transaction) Sign(i int, key *secp.PrivateKey) (*Transaction, error) {
	if i < 0 || i >= len(t.inputs) || key == nil {
		return nil, errors.New("invalid input or key")
	}
	sig := ecdsa.Sign(key, t.inputs[i].Hash[:])
	return t.WithSignature(i, key.PubKey(), sig.Serialize())
}

// WithSignature returns a new PSBT with one verified partial signature.
func (t *Transaction) WithSignature(i int, key *secp.PublicKey, der []byte) (*Transaction, error) {
	if i < 0 || i >= len(t.inputs) || key == nil || t.inputs[i].Signed {
		return nil, errors.New("missing or already signed input")
	}
	pub := key.SerializeCompressed()
	sig, err := ecdsa.ParseDERSignature(der)
	if err != nil || !t.inputs[i].Verify(pub, sig.Serialize()) {
		return nil, errors.New("signature or key does not match input")
	}
	p := *t.packet
	p.Inputs = append([]psbt.PInput(nil), p.Inputs...)
	p.Inputs[i].PartialSigs = []*psbt.PartialSig{{PubKey: pub, Signature: append(sig.Serialize(), byte(txscript.SigHashAll))}}
	result := &Transaction{packet: &p, feeSat: t.feeSat, inputs: append([]SigningInput(nil), t.inputs...)}
	result.inputs[i].Signed = true
	return result, nil
}

// Extract finalizes a copy for wire serialization. Bytes always returns a PSBT.
func (t *Transaction) Extract() (*wire.MsgTx, error) {
	p := *t.packet
	p.Inputs = append([]psbt.PInput(nil), p.Inputs...)
	if err := psbt.MaybeFinalizeAll(&p); err != nil {
		return nil, err
	}
	return psbt.Extract(&p)
}
