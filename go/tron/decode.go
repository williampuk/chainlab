package tron

import (
	"bytes"
	"encoding/hex"
	"errors"

	"github.com/fbsobreira/gotron-sdk/pkg/proto/core"
	"google.golang.org/protobuf/proto"
)

// Decode accepts raw_data or an unsigned or single-signature TRON envelope.
// TRON has no chain ID. The original block reference and clock stay unchanged.
func Decode(owner Address, input []byte) (*Transaction, []byte, error) {
	opts := proto.UnmarshalOptions{DiscardUnknown: true}
	raw := new(core.TransactionRaw)
	var sig []byte
	// The first field of both messages is bytes. Only raw_data has a contract.
	envelope := opts.Unmarshal(input, raw) != nil || len(raw.Contract) == 0
	if envelope {
		var tx core.Transaction
		if err := opts.Unmarshal(input, &tx); err != nil || tx.RawData == nil || len(tx.Signature) > 1 {
			return nil, nil, errors.New("expected TRON raw_data or a single-owner transaction")
		}
		raw = tx.RawData
		if len(tx.Signature) == 1 {
			sig = tx.Signature[0]
		}
	}
	if len(raw.Contract) != 1 || len(raw.RefBlockBytes) != 2 || len(raw.RefBlockHash) != 8 ||
		raw.Timestamp <= 0 || raw.Expiration <= raw.Timestamp || raw.FeeLimit < 0 ||
		raw.RefBlockNum != 0 || len(raw.Auths) != 0 || len(raw.Scripts) != 0 {
		return nil, nil, errors.New("invalid or unsupported TRON raw_data")
	}
	c := raw.Contract[0]
	if c.Parameter == nil || c.PermissionId != 0 || len(c.Provider) != 0 || len(c.ContractName) != 0 {
		return nil, nil, errors.New("expected a default-permission TRON contract")
	}
	var payload proto.Message
	switch c.Type {
	case core.Transaction_Contract_TransferContract:
		payload = new(core.TransferContract)
	case core.Transaction_Contract_TriggerSmartContract:
		payload = new(core.TriggerSmartContract)
	default:
		return nil, nil, errors.New("unsupported TRON contract type")
	}
	if c.Parameter.TypeUrl != "type.googleapis.com/protocol."+c.Type.String() {
		return nil, nil, errors.New("mismatched TRON contract type")
	}
	if err := opts.Unmarshal(c.Parameter.Value, payload); err != nil {
		return nil, nil, err
	}
	encoded, err := proto.Marshal(payload)
	if err != nil || !bytes.Equal(encoded, c.Parameter.Value) {
		return nil, nil, errors.New("unsupported TRON contract encoding")
	}
	unsigned, err := prepare(owner, raw, payload)
	if err != nil {
		return nil, nil, err
	}
	if !envelope {
		if unsigned.rawHex != hex.EncodeToString(input) {
			return nil, nil, errors.New("TRON raw_data changed during decoding")
		}
		return unsigned, nil, nil
	}
	wire := unsigned
	if sig != nil {
		wire, err = unsigned.WithSignature(sig)
		if err != nil {
			return nil, nil, err
		}
	}
	if !bytes.Equal(wire.Bytes, input) {
		return nil, nil, errors.New("TRON envelope changed during decoding")
	}
	return unsigned, sig, nil
}
