package transactions

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"example.com/chainlab/eth"
	"example.com/chainlab/tron"
)

// Paste raw_to_sign_hex or bytes in hex (optional 0x) or standard Base64.
// TRON also accepts the unsigned envelope. Its timestamp and expiration stay fixed.
// For signed bytes leave signature empty. For unsigned input use the same options
// as TestTransactions, including signature{der: "..."} and signer{publicKey: "..."}.
func TestRawTransactions(t *testing.T) {
	cases := []rawCase{
		{
			name:      "raw-eth-native",
			network:   sepolia,
			raw:       "0xef098504a817c800825208940000000000000000000000000000000000000002880de0b6b3a76400008083aa36a78080",
			signer:    signer{publicKey: "", owner: "0000000000000000000000000000000000000001"},
			signature: signature{hex: "", der: ""},
			broadcast: false,
		},
		{
			name:      "raw-eth-transfer",
			network:   sepolia,
			raw:       "+G0JhQSoF8gAgwGGoJQAAAAAAAAAAAAAAAAAAAAAAAAAA4C4RKkFnLsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAyg6o2p4CA",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
		},
		{
			name:      "raw-tron-native",
			network:   shasta,
			raw:       "CgK/8iIIMfLmHQBM7U1AkPb/lac0WmcIARJjCi10eXBlLmdvb2dsZWFwaXMuY29tL3Byb3RvY29sLlRyYW5zZmVyQ29udHJhY3QSMgoVQQAAAAAAAAAAAAAAAAAAAAAAAAABEhVBAAAAAAAAAAAAAAAAAAAAAAAAAAIYwIQ9cLCh/JWnNA==",
			signer:    signer{publicKey: "", owner: "0000000000000000000000000000000000000001"},
			signature: signature{hex: "", der: ""},
			broadcast: false,
		},
		{
			name:      "raw-tron-transfer",
			network:   shasta,
			raw:       "0a02bff2220831f2e61d004ced4d4090f6ff95a7345aae01081f12a9010a31747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e54726967676572536d617274436f6e747261637412740a15412bb61520d97171dfa6f002026ac2261612cb773a12154100000000000000000000000000000000000000032244a9059cbb0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000003270b0a1fc95a734900180c2d72f",
			signer:    signer{fixture: alice},
			signature: signature{signWithFixture: true},
			broadcast: false,
		},
	}
	runCases(t, cases, rawBTCCases())
}

type rawCase struct {
	name      string
	network   testnet
	raw       string
	signer    signer
	signature signature
	broadcast bool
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

func (c rawCase) caseName() string { return c.name }

func (c rawCase) run(t *testing.T, selected bool) {
	t.Helper()
	input, err := decodeRaw(c.raw)
	if err != nil || len(input) == 0 {
		t.Fatal("expected a raw transaction in hex or Base64")
	}
	var parse addressParser
	switch c.network {
	case sepolia:
		parse = eth.ParseAddress
	case shasta:
		parse = tron.ParseAddress
	default:
		t.Fatal("select sepolia or shasta")
	}
	owner, key := c.signer.resolve(t, parse)
	var tx any
	var embedded []byte
	if c.network == sepolia {
		tx, embedded, err = eth.DecodeSepolia(owner, input)
	} else {
		tx, embedded, err = tron.Decode(owner, input)
	}
	if err != nil {
		t.Fatal(err)
	}
	if embedded != nil {
		if c.signature != (signature{}) {
			t.Fatal("signed input already contains a signature")
		}
		c.signature.hex = hex.EncodeToString(embedded)
	}
	process(t, c.name, owner, key, tx, c.signature, c.broadcast, selected)
}
