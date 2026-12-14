// Package tron builds offline, single-owner TRON examples.
package tron

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"example.com/chainlab/shared"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	wire "google.golang.org/protobuf/encoding/protowire"
)

type Address = shared.Address
type Method = shared.Method
type Call = shared.Call

const (
	Native       Method = "TRX"
	Transfer            = shared.Transfer
	Approve             = shared.Approve
	TransferFrom        = shared.TransferFrom
	ApproveFrom         = shared.ApproveFrom
)

// Owner derives the signing account from a public key.
func Owner(pub *secp.PublicKey) Address { return shared.Owner(pub) }

// Protobuf addresses include the TRON prefix. Token arguments stay 20 bytes.
func tron(a Address) []byte { return append([]byte{0x41}, a[:]...) }

// Only the two protobuf field types used by these examples are needed.
func blob(b []byte, n wire.Number, v []byte) []byte {
	return wire.AppendBytes(wire.AppendTag(b, n, wire.BytesType), v)
}

func number(b []byte, n wire.Number, v int64) []byte {
	return wire.AppendVarint(wire.AppendTag(b, n, wire.VarintType), uint64(v))
}

type object = map[string]any

// Transaction.Hash is the TRON transaction ID both before and after signing.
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
	return encode(owner, c, []byte{0x12, 0x34}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 1_700_000_000_000, 1_700_000_060_000, 100_000_000)
}

// BuildShasta expects the 32 decoded bytes of blockID from Shasta's getnowblock.
// The caller selects the network by choosing the node. TRON has no ETH-style chain ID.
// now is Unix time in milliseconds. fee is the contract energy fee cap in sun.
func BuildShasta(owner Address, c Call, blockID [32]byte, now, fee int64) (*Transaction, error) {
	return BuildShastaWithLifetime(owner, c, blockID, now, 60_000, fee)
}

// BuildShastaWithLifetime sets expiration to now plus lifetimeMS, both in milliseconds.
func BuildShastaWithLifetime(owner Address, c Call, blockID [32]byte, now, lifetimeMS, fee int64) (*Transaction, error) {
	if lifetimeMS <= 0 || now > 1<<63-1-lifetimeMS {
		return nil, errors.New("expected a positive lifetime that fits in Unix milliseconds")
	}
	if blockID == [32]byte{} || now <= 0 || (c.Method != Native && fee <= 0) {
		return nil, errors.New("expected a recent block ID, Unix milliseconds and positive contract fee limit")
	}
	// The first eight bytes encode block height. Keep its low two bytes
	// and the following eight bytes of the block ID for replay protection.
	return encode(owner, c, blockID[6:8], blockID[8:16], now, now+lifetimeMS, fee)
}

func encode(owner Address, c Call, ref, block []byte, now, expiration, fee int64) (*Transaction, error) {
	if c.Amount <= 0 {
		return nil, errors.New("expected positive base units")
	}
	x := hex.EncodeToString
	value := object{"owner_address": x(tron(owner))}
	payload := blob(nil, 1, tron(owner))
	name, id := "TransferContract", int64(1)
	if c.Method == Native {
		value["to_address"], value["amount"] = x(tron(c.To)), c.Amount
		payload = number(blob(payload, 2, tron(c.To)), 3, c.Amount)
	} else {
		// TRC-20 transfers call a contract. The token recipient is encoded in data.
		name, id = "TriggerSmartContract", 31
		data, err := c.Calldata()
		if err != nil {
			return nil, err
		}
		value["contract_address"], value["data"] = x(tron(c.Token)), x(data)
		payload = blob(blob(payload, 2, tron(c.Token)), 4, data)
	}
	// Transaction.Contract wraps the typed message in google.protobuf.Any.
	url := "type.googleapis.com/protocol." + name
	param := blob(blob(nil, 1, []byte(url)), 2, payload)
	contract := blob(number(nil, 1, id), 2, param)
	// Rebuild and sign again if time runs out.
	desc := object{"ref_block_bytes": x(ref), "ref_block_hash": x(block), "expiration": expiration, "timestamp": now,
		"contract": []object{{"type": name, "parameter": object{"type_url": url, "value": value}}}}
	// Field numbers follow protocol.Transaction.raw, in wire order.
	raw := blob(blob(nil, 1, ref), 4, block)
	raw = number(blob(number(raw, 8, expiration), 11, contract), 14, now)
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
	return sha256.Sum256(t.raw) == t.Hash && shared.Verify(t.owner, t.Hash, sig)
}

// WithSignature verifies an external signature before attaching it to a copy.
func (t Transaction) WithSignature(sig []byte) (*Transaction, error) {
	if !t.Verify(sig) {
		return nil, errors.New("invalid owner signature")
	}
	return t.render(sig)
}

// Sign returns a signed copy. The signature is outside the hashed raw_data.
func (t Transaction) Sign(key *secp.PrivateKey) (*Transaction, error) {
	return t.WithSignature(shared.Sign(key, t.Hash))
}
