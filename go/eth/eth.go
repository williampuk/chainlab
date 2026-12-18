// Package eth builds offline EIP-155 signing examples.
package eth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"

	"example.com/chainlab/shared"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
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

// Owner derives the signing account from a public key.
func Owner(pub *secp.PublicKey) Address { return shared.Owner(pub) }

// Transaction holds an inspection view, encoded bytes and the digest to sign.
// After signing, Bytes contains the wire transaction. Hash remains the signing digest.
type Transaction struct {
	JSON   json.RawMessage
	Bytes  []byte
	Hash   [32]byte // Signing digest, unchanged by Sign.
	owner  Address
	tx     *types.Transaction
	signer types.EIP155Signer
}

// Build uses fixed Sepolia parameters for reproducible offline examples.
func Build(owner Address, c Call) (*Transaction, error) { return build(owner, c, 11_155_111) }

func build(owner Address, c Call, chain uint64) (*Transaction, error) {
	gas := uint64(21_000)
	if c.Method != Native {
		gas = 100_000
	}
	return encode(owner, c, chain, Params{9, 20_000_000_000, gas})
}

// Params describes one transaction. Refresh these values before signing.
type Params struct {
	Nonce    uint64 // Sender's next sequence number, including pending transactions.
	GasPrice uint64 // Wei paid per unit of gas.
	GasLimit uint64 // Maximum gas units, based on an estimate for this exact call.
}

// BuildSepolia binds the signature to Sepolia. The caller supplies network state.
func BuildSepolia(owner Address, c Call, p Params) (*Transaction, error) {
	return encode(owner, c, 11_155_111, p)
}

func encode(owner Address, c Call, chain uint64, p Params) (*Transaction, error) {
	if p.GasPrice == 0 || p.GasLimit < 21_000 {
		return nil, errors.New("expected positive gas price and at least 21000 gas")
	}
	to := c.To
	value := new(big.Int)
	var data []byte
	if c.Method == Native {
		if c.Amount == nil || c.Amount.IsZero() {
			return nil, errors.New("expected a positive ETH amount in wei")
		}
		value = c.Amount.ToBig()
	} else {
		// Token amounts live in calldata. The contract receives zero ETH.
		to = c.Token
		var err error
		data, err = c.Calldata()
		if err != nil {
			return nil, err
		}
	}
	dest := common.Address(to)
	legacy := &types.LegacyTx{
		Nonce: p.Nonce, GasPrice: new(big.Int).SetUint64(p.GasPrice), Gas: p.GasLimit,
		To: &dest, Value: value, Data: data,
	}
	return prepare(owner, legacy, chain)
}

func prepare(owner Address, legacy *types.LegacyTx, chain uint64) (*Transaction, error) {
	signer := types.NewEIP155Signer(new(big.Int).SetUint64(chain))
	tx := types.NewTx(legacy)
	// Geth exposes the signing hash directly. To also show the EIP-155
	// preimage, marshal a separate copy with (chain ID, 0, 0) in V, R, S.
	legacy.V = signer.ChainID()
	payload, err := types.NewTx(legacy).MarshalBinary()
	if err != nil {
		return nil, err
	}
	t := Transaction{owner: owner, tx: tx, signer: signer, Hash: signer.Hash(tx), Bytes: payload}
	return t.render(nil)
}

// DecodeSepolia accepts the EIP-155 signing payload or a signed legacy transaction.
// Return the unsigned view and, if present, the verified embedded signature.
func DecodeSepolia(owner Address, input []byte) (*Transaction, []byte, error) {
	var tx types.Transaction
	if err := tx.UnmarshalBinary(input); err != nil {
		return nil, nil, err
	}
	if tx.Type() != types.LegacyTxType || tx.To() == nil {
		return nil, nil, errors.New("expected a legacy Ethereum transfer or contract call")
	}
	const chain = 11_155_111
	unsigned, err := prepare(owner, &types.LegacyTx{
		Nonce: tx.Nonce(), GasPrice: tx.GasPrice(), Gas: tx.Gas(),
		To: tx.To(), Value: tx.Value(), Data: tx.Data(),
	}, chain)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(input, unsigned.Bytes) {
		return unsigned, nil, nil
	}
	v, r, s := tx.RawSignatureValues()
	if !v.IsUint64() || v.Uint64()-2*chain-35 > 1 || r.BitLen() > 256 || s.BitLen() > 256 {
		return nil, nil, errors.New("expected a Sepolia EIP-155 transaction")
	}
	sig := make([]byte, 65)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:64])
	sig[64] = byte(v.Uint64() - 2*chain - 35)
	signed, err := unsigned.WithSignature(sig)
	if err != nil || !bytes.Equal(signed.Bytes, input) {
		return nil, nil, errors.New("invalid signed Sepolia transaction for this owner")
	}
	return unsigned, sig, nil
}

func (t Transaction) render(sig []byte) (*Transaction, error) {
	x := hex.EncodeToString
	tx := t.tx
	view := map[string]any{
		"chainId": t.signer.ChainID(), "from": x(t.owner[:]), "signingHash": x(t.Hash[:]),
		"nonce": x(new(big.Int).SetUint64(tx.Nonce()).Bytes()), "gasPrice": x(tx.GasPrice().Bytes()),
		"gas": x(new(big.Int).SetUint64(tx.Gas()).Bytes()), "to": x(tx.To().Bytes()),
		"value": x(tx.Value().Bytes()), "data": x(tx.Data()),
		"nonce_decimal": tx.Nonce(), "gas_limit": tx.Gas(), "gas_price_wei": tx.GasPrice().String(), "value_wei": tx.Value().String(),
	}
	if args := shared.TokenArguments(tx.Data()); args != nil {
		view["decoded_call"] = args
	}
	if sig != nil {
		signed, err := tx.WithSignature(t.signer, sig)
		if err != nil {
			return nil, err
		}
		t.Bytes, err = signed.MarshalBinary()
		if err != nil {
			return nil, err
		}
		v, r, s := signed.RawSignatureValues()
		view["v"], view["r"], view["s"] = v, x(r.Bytes()), x(s.Bytes())
		view["signature"] = x(sig)
		view["txID"] = x(signed.Hash().Bytes())
	}
	var err error
	t.JSON, err = json.Marshal(view)
	return &t, err
}

// Verify checks the signer and rejects the alternate high-S form of an Ethereum signature.
func (t Transaction) Verify(sig []byte) bool {
	var s secp.ModNScalar
	if len(sig) != 65 || s.SetByteSlice(sig[32:64]) || s.IsOverHalfOrder() {
		return false
	}
	return t.signer.Hash(t.tx) == t.Hash && shared.Verify(t.owner, t.Hash, sig)
}

// WithSignature verifies an external signature before attaching it to a copy.
func (t Transaction) WithSignature(sig []byte) (*Transaction, error) {
	if !t.Verify(sig) {
		return nil, errors.New("invalid owner signature")
	}
	return t.render(sig)
}

// Sign returns a signed copy without sending anything to a node.
func (t Transaction) Sign(key *secp.PrivateKey) (*Transaction, error) {
	return t.WithSignature(shared.Sign(key, t.Hash))
}
