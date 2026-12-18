package transactions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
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

func fixtureKey(t *testing.T, fixture string) *secp.PrivateKey {
	t.Helper()
	if fixture != alice && fixture != bob {
		t.Fatal("unknown fixture")
	}
	data, err := hex.DecodeString(fixture)
	if err != nil {
		t.Fatal(err)
	}
	key := secp.PrivKeyFromBytes(data)
	t.Cleanup(key.Zero)
	return key
}

func (s signer) resolve(t *testing.T, parse addressParser) (shared.Address, *secp.PrivateKey) {
	t.Helper()
	if s.fixture != "" {
		if s.publicKey != "" || s.owner != "" {
			t.Fatal("choose a fixture or an external signer")
		}
		key := fixtureKey(t, s.fixture)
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

type namedCase interface {
	caseName() string
	run(*testing.T, bool)
}

func runCases[T namedCase](t *testing.T, rows []T, bitcoin []btcCase) {
	cases := make([]namedCase, 0, len(rows)+len(bitcoin))
	for _, row := range rows {
		cases = append(cases, row)
	}
	for _, row := range bitcoin {
		cases = append(cases, row)
	}
	t.Helper()
	selected := os.Getenv("CHAINLAB_CASE")
	seen := make(map[string]bool)
	for _, tc := range cases {
		if tc.caseName() == "" || seen[tc.caseName()] {
			t.Fatalf("empty or duplicate case name %q", tc.caseName())
		}
		seen[tc.caseName()] = true
	}
	if selected != "" && !seen[selected] {
		t.Fatalf("no transaction matched CHAINLAB_CASE=%q", selected)
	}
	for _, tc := range cases {
		if selected != "" && selected != tc.caseName() {
			continue
		}
		t.Run(tc.caseName(), func(t *testing.T) {
			tc.run(t, selected == tc.caseName())
		})
	}
}

func (c transactionCase) caseName() string { return c.name }

func (c transactionCase) run(t *testing.T, selected bool) {
	t.Helper()
	switch p := c.params.(type) {
	case eth.Params:
		owner, key := c.signer.resolve(t, eth.ParseAddress)
		tx, err := eth.BuildSepolia(owner, c.call, p)
		if err != nil {
			t.Fatal(err)
		}
		process(t, c.name, owner, key, tx, c.signature, c.broadcast, selected)
	case shastaParams:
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
		process(t, c.name, owner, key, tx, c.signature, c.broadcast, selected)
	default:
		t.Fatalf("unsupported transaction params %T", p)
	}
}

func process(t *testing.T, name string, owner shared.Address, key *secp.PrivateKey, tx any, signature signature, broadcast, selected bool) {
	t.Helper()
	var signedJSON json.RawMessage
	var wire []byte
	var network testnet
	switch tx := tx.(type) {
	case *eth.Transaction:
		network = sepolia
		if [32]byte(shared.Keccak(tx.Bytes)) != tx.Hash {
			t.Fatal("EIP-155 payload does not match digest")
		}
		t.Logf("owner=%x unsigned=%s\nraw_to_sign_hex=%x\nhash_algorithm=Keccak-256\nhash=%x", owner, tx.JSON, tx.Bytes, tx.Hash)
		sig := signature.load(t, owner, key, tx.Hash)
		if sig == nil {
			t.Log("unsigned preview, skipping broadcast")
			return
		}
		signed, err := tx.WithSignature(sig)
		if err != nil {
			t.Fatal(err)
		}
		signedJSON, wire = signed.JSON, signed.Bytes
	case *tron.Transaction:
		network = shasta
		// Only the serialized inner raw_data is hashed.
		var view struct {
			Raw  string                                `json:"raw_data_hex"`
			Data struct{ Timestamp, Expiration int64 } `json:"raw_data"`
		}
		if err := json.Unmarshal(tx.JSON, &view); err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(view.Raw)
		if err != nil || sha256.Sum256(raw) != tx.Hash {
			t.Fatal("TRON raw_data does not match digest")
		}
		t.Logf("timestamp_ms=%d\nexpiration_ms=%d", view.Data.Timestamp, view.Data.Expiration)
		t.Logf("owner=%x unsigned=%s\nraw_to_sign_hex=%s\nhash_algorithm=SHA-256\nhash=%x", owner, tx.JSON, view.Raw, tx.Hash)
		sig := signature.load(t, owner, key, tx.Hash)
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
		t.Fatalf("unsupported transaction %T", tx)
	}
	t.Logf("signature_verified=true\nsigned=%s\nbytes=%x", signedJSON, wire)
	if !broadcast {
		return
	}
	if !selected {
		t.Logf("broadcast skipped, select CHAINLAB_CASE=%s to submit", name)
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
