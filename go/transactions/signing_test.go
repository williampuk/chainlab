package transactions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"example.com/chainlab/eth"
	"example.com/chainlab/shared"
	"example.com/chainlab/tron"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Public test keys shared with the Rust examples. Never fund these accounts.
const (
	alice = "2ce9bb8919b0f040643aa3d7e8aae1408c71c51c6fe0b31e042da696e2e9be8b"
	bob   = "59637a347d5705c6b6ee3691e8eb3847cbda091172c81b90f44d88f36bbe7236"
)

type signer struct {
	fixture   string
	publicKey string
	owner     string // fallback when publicKey is empty
}

type signature struct {
	hex, der        string
	signWithFixture bool
}

type transactionCase struct {
	name      string
	signer    signer
	call      shared.Call
	params    any // eth.Params for Sepolia or shastaParams for Shasta
	signature signature
	broadcast bool
}

type shastaParams struct {
	blockIDHex                           string
	timestampMS, lifetimeMS, feeLimitSun int64
}

type addressParser func(string) (shared.Address, error)

func mustAddress(t *testing.T, parse addressParser, text string) shared.Address {
	t.Helper()
	a, err := parse(text)
	if err != nil {
		t.Fatalf("invalid address %q: %v", text, err)
	}
	return a
}

func (s signer) resolve(t *testing.T, parse addressParser) (shared.Address, *secp.PrivateKey) {
	t.Helper()
	if s.fixture != "" {
		if s.publicKey != "" || s.owner != "" {
			t.Fatal("choose a fixture or an external signer")
		}
		if s.fixture != alice && s.fixture != bob {
			t.Fatal("unknown fixture")
		}
		data, err := hex.DecodeString(s.fixture)
		if err != nil {
			t.Fatal(err)
		}
		key := secp.PrivKeyFromBytes(data)
		t.Cleanup(key.Zero)
		return shared.Owner(key.PubKey()), key
	}
	if s.publicKey != "" {
		a, err := shared.LoadOwner(s.publicKey)
		if err != nil {
			t.Fatal(err)
		}
		return a, nil
	}
	return mustAddress(t, parse, s.owner), nil
}

func (s signature) load(t *testing.T, owner shared.Address, key *secp.PrivateKey, hash [32]byte) []byte {
	t.Helper()
	if s.signWithFixture {
		if key == nil || s.hex != "" || s.der != "" {
			t.Fatal("signWithFixture needs a fixture and no pasted signature")
		}
		return shared.Sign(key, hash)
	}
	if s.hex == "" && s.der == "" {
		return nil
	}
	sig, err := shared.LoadSignature(owner, hash, s.hex, s.der)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (c transactionCase) run(t *testing.T, selected bool) {
	t.Helper()
	var signedJSON json.RawMessage
	var wire []byte
	var network testnet
	switch p := c.params.(type) {
	case eth.Params:
		network = sepolia
		owner, key := c.signer.resolve(t, eth.ParseAddress)
		tx, err := eth.BuildSepolia(owner, c.call, p)
		if err != nil {
			t.Fatal(err)
		}
		if [32]byte(shared.Keccak(tx.Bytes)) != tx.Hash {
			t.Fatal("EIP-155 payload does not match digest")
		}
		t.Logf("owner=%x unsigned=%s\nraw_to_sign_hex=%x\nhash_algorithm=Keccak-256\nhash=%x", owner, tx.JSON, tx.Bytes, tx.Hash)
		sig := c.signature.load(t, owner, key, tx.Hash)
		if sig == nil {
			t.Log("unsigned preview, skipping broadcast")
			return
		}
		signed, err := tx.WithSignature(sig)
		if err != nil {
			t.Fatal(err)
		}
		signedJSON, wire = signed.JSON, signed.Bytes
	case shastaParams:
		network = shasta
		owner, key := c.signer.resolve(t, tron.ParseAddress)
		id, err := hex.DecodeString(p.blockIDHex)
		if err != nil || len(id) != 32 {
			t.Fatal("blockIDHex must contain exactly 64 hex digits without 0x")
		}
		if p.timestampMS == 0 {
			p.timestampMS = time.Now().UnixMilli()
		}
		tx, err := tron.BuildShastaWithLifetime(owner, c.call, [32]byte(id), p.timestampMS, p.lifetimeMS, p.feeLimitSun)
		if err != nil {
			t.Fatal(err)
		}
		// Only the serialized inner raw_data is hashed.
		var view struct {
			Raw string `json:"raw_data_hex"`
		}
		if err := json.Unmarshal(tx.JSON, &view); err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(view.Raw)
		if err != nil || sha256.Sum256(raw) != tx.Hash {
			t.Fatal("TRON raw_data does not match digest")
		}
		t.Logf("timestamp_ms=%d\nexpiration_ms=%d", p.timestampMS, p.timestampMS+p.lifetimeMS)
		t.Logf("owner=%x unsigned=%s\nraw_to_sign_hex=%s\nhash_algorithm=SHA-256\nhash=%x", owner, tx.JSON, view.Raw, tx.Hash)
		sig := c.signature.load(t, owner, key, tx.Hash)
		if sig == nil {
			t.Log("unsigned preview, skipping broadcast")
			return
		}
		signed, err := tx.WithSignature(sig)
		if err != nil {
			t.Fatal(err)
		}
		signedJSON, wire = signed.JSON, signed.Bytes
	default:
		t.Fatalf("unsupported transaction params %T", p)
	}
	t.Logf("signature_verified=true\nsigned=%s\nbytes=%x", signedJSON, wire)
	if !c.broadcast {
		return
	}
	if !selected {
		t.Logf("broadcast skipped, select CHAINLAB_CASE=%s to submit", c.name)
		return
	}
	var view struct{ TxID string }
	if err := json.Unmarshal(signedJSON, &view); err != nil {
		t.Fatal(err)
	}
	if err := network.submit(wire, view.TxID); err != nil {
		t.Fatal(err)
	}
	t.Logf("broadcast_accepted=true txID=%s", view.TxID)
}
