// Package tron builds offline, single-owner TRON examples.
package tron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"

	"example.com/chainlab/shared"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/fbsobreira/gotron-sdk/pkg/address"
	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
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
func tron(a Address) []byte { return append([]byte{address.TronBytePrefix}, a[:]...) }

type object = map[string]any

// Transaction.Hash is the TRON transaction ID both before and after signing.
type Transaction struct {
	JSON        json.RawMessage
	Bytes       []byte
	Hash        [32]byte
	owner       Address
	raw         *core.TransactionRaw
	rawHex      string
	description object
	arguments   map[string]string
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
	raw := &core.TransactionRaw{
		RefBlockBytes: ref, RefBlockHash: block, Timestamp: now, Expiration: expiration,
	}
	var payload proto.Message
	contract := &core.Transaction_Contract{}
	if c.Method == Native {
		if c.Amount == nil || c.Amount.IsZero() || c.Amount.CmpUint64(math.MaxInt64) > 0 {
			return nil, errors.New("expected a positive TRX amount that fits in int64 sun")
		}
		amount := int64(c.Amount.Uint64())
		contract.Type = core.Transaction_Contract_TransferContract
		payload = &core.TransferContract{OwnerAddress: tron(owner), ToAddress: tron(c.To), Amount: amount}
	} else {
		data, err := c.Calldata()
		if err != nil {
			return nil, err
		}
		contract.Type = core.Transaction_Contract_TriggerSmartContract
		payload = &core.TriggerSmartContract{OwnerAddress: tron(owner), ContractAddress: tron(c.Token), Data: data}
		raw.FeeLimit = fee
	}
	param, err := anypb.New(payload)
	if err != nil {
		return nil, err
	}
	contract.Parameter = param
	raw.Contract = []*core.Transaction_Contract{contract}
	return prepare(owner, raw, payload)
}

func prepare(owner Address, raw *core.TransactionRaw, payload proto.Message) (*Transaction, error) {
	x := hex.EncodeToString
	contract := raw.Contract[0]
	value := object{"owner_address": x(tron(owner))}
	var arguments map[string]string
	switch p := payload.(type) {
	case *core.TransferContract:
		if !bytes.Equal(p.OwnerAddress, tron(owner)) || len(p.ToAddress) != 21 || p.ToAddress[0] != address.TronBytePrefix || p.Amount <= 0 {
			return nil, errors.New("invalid TRX transfer or mismatched owner")
		}
		value["to_address"], value["amount"] = x(p.ToAddress), p.Amount
	case *core.TriggerSmartContract:
		if !bytes.Equal(p.OwnerAddress, tron(owner)) || len(p.ContractAddress) != 21 || p.ContractAddress[0] != address.TronBytePrefix {
			return nil, errors.New("invalid contract address or mismatched owner")
		}
		if p.CallValue != 0 || p.CallTokenValue != 0 || p.TokenId != 0 {
			return nil, errors.New("TRON calls with attached funds are unsupported")
		}
		value["contract_address"], value["data"] = x(p.ContractAddress), x(p.Data)
		arguments = shared.TokenArguments(p.Data)
	default:
		return nil, errors.New("unsupported TRON contract")
	}
	encoded, err := proto.Marshal(raw)
	if err != nil {
		return nil, err
	}

	// Keep the node-style hex view separate from protobuf's default JSON format.
	desc := object{
		"ref_block_bytes": x(raw.RefBlockBytes), "ref_block_hash": x(raw.RefBlockHash), "expiration": raw.Expiration, "timestamp": raw.Timestamp,
		"contract": []object{{"type": contract.Type.String(), "parameter": object{"type_url": contract.Parameter.TypeUrl, "value": value}}},
	}
	if len(raw.Data) != 0 {
		desc["data"] = x(raw.Data)
	}
	if raw.FeeLimit != 0 {
		desc["fee_limit"] = raw.FeeLimit
	}
	t := Transaction{owner: owner, raw: raw, rawHex: x(encoded), description: desc, arguments: arguments, Hash: sha256.Sum256(encoded)}
	return t.render(nil)
}

func (t Transaction) render(sig []byte) (*Transaction, error) {
	x := hex.EncodeToString
	view := object{"visible": false, "txID": x(t.Hash[:]), "raw_data": t.description, "raw_data_hex": t.rawHex}
	if t.arguments != nil {
		view["decoded_call"] = t.arguments
	}
	tx := &core.Transaction{RawData: t.raw}
	if sig != nil {
		tx.Signature = [][]byte{sig}
		view["signature"] = []string{x(sig)}
	}
	var err error
	t.Bytes, err = proto.Marshal(tx)
	if err != nil {
		return nil, err
	}
	t.JSON, err = json.Marshal(view)
	return &t, err
}

// Verify checks a detached R || S || recovery ID against the original build.
func (t Transaction) Verify(sig []byte) bool {
	raw, err := proto.Marshal(t.raw)
	return err == nil && sha256.Sum256(raw) == t.Hash && shared.Verify(t.owner, t.Hash, sig)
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
