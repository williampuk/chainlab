// Package shared handles the address, token encoding and signature formats common to both chains.
package shared

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/holiman/uint256"
	"golang.org/x/crypto/sha3"
)

// Address is the last 20 bytes of the public key hash, without network prefixes.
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

// Call describes the action before either chain adds its own transaction fields.
// Token identifies the contract. From is the source account for *From methods.
// An approval sets a spending allowance. It does not move tokens.
type Call struct {
	Method          Method
	Token, From, To Address      // To means spender for approvals.
	Amount          *uint256.Int // Base units. Token amounts may be zero.
}

// Use the method signatures above as the single source of the token ABI.
var tokenABI = func() abi.ABI {
	var functions []abi.SelectorMarshaling
	for _, method := range []Method{Transfer, Approve, TransferFrom, ApproveFrom} {
		f, err := abi.ParseSelector(string(method))
		if err != nil {
			panic(err)
		}
		functions = append(functions, f)
	}
	data, err := json.Marshal(functions)
	if err != nil {
		panic(err)
	}
	contract, err := abi.JSON(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	return contract
}()

// Calldata encodes a token call for Ethereum or TRON.
func (c Call) Calldata() ([]byte, error) {
	if c.Amount == nil {
		return nil, errors.New("missing token amount")
	}
	name, _, _ := strings.Cut(string(c.Method), "(")
	to, amount := common.Address(c.To), c.Amount.ToBig()
	switch c.Method {
	case TransferFrom, ApproveFrom:
		return tokenABI.Pack(name, common.Address(c.From), to, amount)
	case Transfer, Approve:
		return tokenABI.Pack(name, to, amount)
	default:
		return nil, errors.New("unknown method")
	}
}

// TokenArguments describes an exact ABI match for inspection. A matching
// selector alone cannot establish what a deployed contract actually does.
func TokenArguments(data []byte) map[string]string {
	method, err := tokenABI.MethodById(data)
	if err != nil {
		return nil
	}
	values, err := method.Inputs.Unpack(data[4:])
	if err != nil {
		return nil
	}
	encoded, err := method.Inputs.Pack(values...)
	if err != nil || !bytes.Equal(encoded, data[4:]) {
		return nil
	}
	fields := map[string]string{
		"method":            method.Name,
		"amount_base_units": values[len(values)-1].(*big.Int).String(),
	}
	if len(values) == 3 {
		fields["from"] = hex.EncodeToString(values[0].(common.Address).Bytes())
	}
	target := "recipient"
	if method.Name == "approve" || method.Name == "approveFrom" {
		target = "spender"
	}
	fields[target] = hex.EncodeToString(values[len(values)-2].(common.Address).Bytes())
	return fields
}

// LoadSignature accepts either recoverable hex or a DER signature in Base64,
// hex or a binary @path. The digest is the exact transaction hash sent to the signer.
func LoadSignature(owner Address, hash [32]byte, signatureHex, signatureDER string) ([]byte, error) {
	_, sig, err := LoadSignatureFor(hash, signatureHex, signatureDER, func(key *secp.PublicKey) bool { return Owner(key) == owner })
	return sig, err
}

// LoadSignatureFor matches the recovered key against the chain's owner rule.
// The returned signature is R || S || recovery ID.
func LoadSignatureFor(hash [32]byte, signatureHex, signatureDER string, matches func(*secp.PublicKey) bool) (*secp.PublicKey, []byte, error) {
	if (signatureHex == "") == (signatureDER == "") {
		return nil, nil, errors.New("supply exactly one of signatureHex and signatureDER")
	}
	if signatureHex != "" {
		sig, err := hex.DecodeString(signatureHex)
		key := recoverKey(hash, sig)
		if err != nil || key == nil || !matches(key) {
			return nil, nil, errors.New("invalid R || S || recovery ID for this owner and digest")
		}
		return key, sig, nil
	}

	data, err := loadSignerBytes(signatureDER)
	if err != nil {
		return nil, nil, fmt.Errorf("read DER signature: %w", err)
	}
	parsed, err := ecdsa.ParseDERSignature(data)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid DER signature: %w", err)
	}
	// DER omits the recovery ID. Normalize before finding the matching parity.
	r, s := parsed.R(), parsed.S()
	if s.IsOverHalfOrder() {
		s.Negate()
	}
	sig := make([]byte, 65)
	r.PutBytesUnchecked(sig[:32])
	s.PutBytesUnchecked(sig[32:64])
	for id := byte(0); id <= 1; id++ {
		sig[64] = id
		if key := recoverKey(hash, sig); key != nil && matches(key) {
			return key, sig, nil
		}
	}
	return nil, nil, errors.New("DER signature does not match this owner and digest")
}

func Verify(owner Address, hash [32]byte, sig []byte) bool {
	key := recoverKey(hash, sig)
	return key != nil && Owner(key) == owner
}

func recoverKey(hash [32]byte, sig []byte) *secp.PublicKey {
	if len(sig) != 65 || sig[64] > 1 {
		return nil
	}
	compact := append([]byte{27 + sig[64]}, sig[:64]...)
	key, _, err := ecdsa.RecoverCompact(compact, hash[:])
	if err != nil {
		return nil
	}
	return key
}

// Sign takes an already hashed transaction. Move the recovery byte from
// the library's header to the end so both chains can use R || S || recovery ID.
func Sign(key *secp.PrivateKey, hash [32]byte) []byte {
	compact := ecdsa.SignCompact(key, hash[:], false)
	return append(compact[1:], compact[0]-27)
}
