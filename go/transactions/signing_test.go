package transactions

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"example.com/chainlab/shared"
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

func decodeRaw(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return hex.DecodeString(s[2:])
	}
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	if strings.HasSuffix(s, "=") {
		return base64.StdEncoding.Strict().DecodeString(s)
	}
	return base64.RawStdEncoding.Strict().DecodeString(s)
}

func rawBytes(t *testing.T, raw string) []byte {
	t.Helper()
	input, err := decodeRaw(raw)
	if err != nil || len(input) == 0 {
		t.Fatal("expected a raw transaction in hex or Base64")
	}
	return input
}

func (s signature) withEmbedded(t *testing.T, embedded []byte) signature {
	t.Helper()
	if embedded != nil {
		if s != (signature{}) {
			t.Fatal("signed input already contains a signature")
		}
		s.hex = hex.EncodeToString(embedded)
	}
	return s
}

func printSigned(t *testing.T, name string, network testnet, signedJSON json.RawMessage, wire []byte, broadcast, selected bool) {
	t.Helper()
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
