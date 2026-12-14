// Package chainlab builds offline, single-owner TRON examples.
package chainlab

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
	wire "google.golang.org/protobuf/encoding/protowire"
)

// Address holds the 20 ETH-style bytes. TRON adds 41 (hex) outside the ABI.
type Address [20]byte

func (a Address) tron() []byte { return append([]byte{0x41}, a[:]...) }
func keccak(data []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	return h.Sum(nil)
}
func Owner(pub *secp.PublicKey) Address {
	// Drop the uncompressed point marker before hashing X || Y.
	return Address(keccak(pub.SerializeUncompressed()[1:])[12:])
}

type Method string

const (
	Native       Method = "TRX"
	Transfer     Method = "transfer(address,uint256)"
	Approve      Method = "approve(address,uint256)"
	TransferFrom Method = "transferFrom(address,address,uint256)"
	// Custom example only. Check your actual contract ABI.
	ApproveFrom Method = "approveFrom(address,address,uint256)"
)

type Call struct {
	Method          Method
	Token, From, To Address // To means spender for approvals.
	Amount          int64   // Positive base units, deliberately limited to int64.
}

// Only the two protobuf field types used by these examples are needed.
func blob(b []byte, n wire.Number, v []byte) []byte {
	return wire.AppendBytes(wire.AppendTag(b, n, wire.BytesType), v)
}
func number(b []byte, n wire.Number, v int64) []byte {
	return wire.AppendVarint(wire.AppendTag(b, n, wire.VarintType), uint64(v))
}
func (c Call) calldata() ([]byte, error) {
	// First four Keccak bytes select the function. Each argument occupies
	// a 32-byte word, left padded with zeros (including addresses).
	data := keccak([]byte(c.Method))[:4]
	address := func(a Address) { data = append(data, make([]byte, 12)...); data = append(data, a[:]...) }
	switch c.Method {
	case TransferFrom, ApproveFrom:
		address(c.From)
	case Transfer, Approve:
	default:
		return nil, errors.New("unknown method")
	}
	address(c.To)
	data = append(data, make([]byte, 24)...)
	return binary.BigEndian.AppendUint64(data, uint64(c.Amount)), nil
}

type object = map[string]any
type Transaction struct {
	JSON        json.RawMessage
	Bytes       []byte
	Hash        [32]byte
	owner       Address
	raw         []byte
	description object
}

// Build fixes the block reference and clock for reproducible tests.
func Build(owner Address, c Call) (*Transaction, error) {
	if c.Amount <= 0 {
		return nil, errors.New("expected positive base units")
	}
	x := hex.EncodeToString
	value := object{"owner_address": x(owner.tron())}
	payload := blob(nil, 1, owner.tron())
	name, id := "TransferContract", int64(1)
	if c.Method == Native {
		value["to_address"], value["amount"] = x(c.To.tron()), c.Amount
		payload = number(blob(payload, 2, c.To.tron()), 3, c.Amount)
	} else {
		name, id = "TriggerSmartContract", 31
		data, err := c.calldata()
		if err != nil {
			return nil, err
		}
		value["contract_address"], value["data"] = x(c.Token.tron()), x(data)
		payload = blob(blob(payload, 2, c.Token.tron()), 4, data)
	}
	// Transaction.Contract wraps the typed message in google.protobuf.Any.
	url := "type.googleapis.com/protocol." + name
	param := blob(blob(nil, 1, []byte(url)), 2, payload)
	contract := blob(number(nil, 1, id), 2, param)
	const now, fee = 1700000000000, 100000000
	ref, block := []byte{0x12, 0x34}, []byte{1, 2, 3, 4, 5, 6, 7, 8}
	desc := object{"ref_block_bytes": x(ref), "ref_block_hash": x(block), "expiration": now + 60000, "timestamp": now,
		"contract": []object{{"type": name, "parameter": object{"type_url": url, "value": value}}}}
	// Field numbers follow protocol.Transaction.raw, in wire order.
	raw := blob(blob(nil, 1, ref), 4, block)
	raw = number(blob(number(raw, 8, now+60000), 11, contract), 14, now)
	if c.Method != Native {
		raw = number(raw, 18, fee)
		desc["fee_limit"] = fee
	}
	t := Transaction{owner: owner, raw: raw, description: desc, Hash: sha256.Sum256(raw)}
	return t.render(nil)
}

func (t Transaction) render(sig []byte) (*Transaction, error) {
	x := hex.EncodeToString
	view := object{"visible": false, "txID": x(t.Hash[:]), "raw_data": t.description, "raw_data_hex": x(t.raw)}
	t.Bytes = blob(nil, 1, t.raw)
	if sig != nil {
		t.Bytes = blob(t.Bytes, 2, sig)
		view["signature"] = []string{x(sig)}
	}
	var err error
	t.JSON, err = json.Marshal(view)
	return &t, err
}

// Verify checks a detached R || S || recovery ID against the original build.
func (t Transaction) Verify(sig []byte) bool {
	if len(sig) != 65 || sig[64] > 1 || sha256.Sum256(t.raw) != t.Hash {
		return false
	}
	// This library puts 27 + recovery ID first for uncompressed keys.
	compact := append([]byte{27 + sig[64]}, sig[:64]...)
	pub, _, err := ecdsa.RecoverCompact(compact, t.Hash[:])
	// Recovery alone can yield a key even for the wrong digest. Bind it
	// to the owner encoded in the transaction, not a caller-supplied key.
	return err == nil && Owner(pub) == t.owner
}

func (t Transaction) WithSignature(sig []byte) (*Transaction, error) {
	if !t.Verify(sig) {
		return nil, errors.New("invalid owner signature")
	}
	return t.render(sig)
}

// Sign returns a signed copy. The signature is outside the hashed raw_data.
func (t Transaction) Sign(key *secp.PrivateKey) (*Transaction, error) {
	compact := ecdsa.SignCompact(key, t.Hash[:], false)
	return t.WithSignature(append(compact[1:], compact[0]-27))
}
