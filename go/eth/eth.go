// Package eth builds offline EIP-155 signing examples.
package eth

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"

	"example.com/chainlab/shared"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type Address = shared.Address
type Method = shared.Method
type Call = shared.Call

const (
	Native       Method = "ETH"
	Transfer            = shared.Transfer
	Approve             = shared.Approve
	TransferFrom        = shared.TransferFrom
	ApproveFrom         = shared.ApproveFrom
)

func Owner(pub *secp.PublicKey) Address { return shared.Owner(pub) }

// All strings and list payloads in these fixtures are shorter than 256 bytes.
func prefix(base byte, b []byte) []byte {
	if len(b) <= 55 {
		return append([]byte{base + byte(len(b))}, b...)
	}
	return append([]byte{base + 56, byte(len(b))}, b...)
}

func rlp(fields ...[]byte) []byte {
	var payload []byte
	for _, f := range fields {
		if len(f) == 1 && f[0] < 128 {
			payload = append(payload, f[0])
		} else {
			payload = append(payload, prefix(128, f)...)
		}
	}
	return prefix(192, payload)
}

func integer(v uint64) []byte { return bytes.TrimLeft(binary.BigEndian.AppendUint64(nil, v), "\x00") }

type Transaction struct {
	JSON   json.RawMessage
	Bytes  []byte
	Hash   [32]byte // Signing digest, unchanged by Sign.
	owner  Address
	chain  uint64
	fields [][]byte
}

// Build uses fixed Sepolia parameters for reproducible offline examples.
func Build(owner Address, c Call) (*Transaction, error) { return build(owner, c, 11_155_111) }

func build(owner Address, c Call, chain uint64) (*Transaction, error) {
	if c.Amount <= 0 {
		return nil, errors.New("expected positive base units")
	}
	to, value, gas := c.To, uint64(c.Amount), uint64(21000)
	var data []byte
	if c.Method != Native {
		var err error
		data, err = c.Calldata()
		if err != nil {
			return nil, err
		}
		to, value, gas = c.Token, 0, 100000
	}
	fields := [][]byte{integer(9), integer(20_000_000_000), integer(gas), to[:], integer(value), data}
	t := Transaction{owner: owner, chain: chain, fields: fields}
	t.Hash = [32]byte(shared.Keccak(t.unsigned()))
	return t.render(nil)
}

func (t Transaction) unsigned() []byte { return rlp(append(t.fields, integer(t.chain), nil, nil)...) }

func (t Transaction) render(sig []byte) (*Transaction, error) {
	x := hex.EncodeToString
	view := map[string]any{"chainId": t.chain, "from": x(t.owner[:]), "signingHash": x(t.Hash[:])}
	for i, name := range []string{"nonce", "gasPrice", "gas", "to", "value", "data"} {
		view[name] = x(t.fields[i])
	}
	t.Bytes = t.unsigned()
	if sig != nil {
		v := 35 + 2*t.chain + uint64(sig[64])
		r, s := bytes.TrimLeft(sig[:32], "\x00"), bytes.TrimLeft(sig[32:64], "\x00")
		t.Bytes = rlp(append(t.fields, integer(v), r, s)...)
		view["v"], view["r"], view["s"] = v, x(r), x(s)
		view["signature"] = x(sig)
		view["txID"] = x(shared.Keccak(t.Bytes))
	}
	var err error
	t.JSON, err = json.Marshal(view)
	return &t, err
}

func (t Transaction) Verify(sig []byte) bool {
	var s secp.ModNScalar
	if len(sig) != 65 || s.SetByteSlice(sig[32:64]) || s.IsOverHalfOrder() {
		return false
	}
	return [32]byte(shared.Keccak(t.unsigned())) == t.Hash && shared.Verify(t.owner, t.Hash, sig)
}

func (t Transaction) WithSignature(sig []byte) (*Transaction, error) {
	if !t.Verify(sig) {
		return nil, errors.New("invalid owner signature")
	}
	return t.render(sig)
}

func (t Transaction) Sign(key *secp.PrivateKey) (*Transaction, error) {
	return t.WithSignature(shared.Sign(key, t.Hash))
}
