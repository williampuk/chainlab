package shared

import (
	"encoding/binary"
	"errors"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

type Address [20]byte

func Keccak(data []byte) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	return h.Sum(nil)
}

func Owner(pub *secp.PublicKey) Address {
	// Drop the uncompressed point marker before hashing X || Y.
	return Address(Keccak(pub.SerializeUncompressed()[1:])[12:])
}

type Method string

const (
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

func (c Call) Calldata() ([]byte, error) {
	// First four Keccak bytes select the function. Each argument occupies
	// a 32-byte word, left padded with zeros (including addresses).
	data := Keccak([]byte(c.Method))[:4]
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

func Verify(owner Address, hash [32]byte, sig []byte) bool {
	if len(sig) != 65 || sig[64] > 1 {
		return false
	}
	// This library puts 27 + recovery ID first for uncompressed keys.
	compact := append([]byte{27 + sig[64]}, sig[:64]...)
	pub, _, err := ecdsa.RecoverCompact(compact, hash[:])
	// Recovery alone can yield a key even for the wrong digest. Bind it
	// to the owner encoded in the transaction, not a caller-supplied key.
	return err == nil && Owner(pub) == owner
}

func Sign(key *secp.PrivateKey, hash [32]byte) []byte {
	compact := ecdsa.SignCompact(key, hash[:], false)
	return append(compact[1:], compact[0]-27)
}
