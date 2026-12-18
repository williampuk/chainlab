package shared

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// ParsePublicKey accepts SEC1 bytes or a DER SubjectPublicKeyInfo.
// The two canonical DER headers specify id-ecPublicKey, named curve secp256k1
// and a byte-aligned BIT STRING containing a compressed or uncompressed point.
func ParsePublicKey(data []byte) (*secp.PublicKey, error) {
	const algorithm = "\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x05\x2b\x81\x04\x00\x0a"
	const compressed = "\x30\x36" + algorithm + "\x03\x22\x00"
	const uncompressed = "\x30\x56" + algorithm + "\x03\x42\x00"
	switch {
	case len(data) == len(compressed)+33 && bytes.HasPrefix(data, []byte(compressed)):
		data = data[len(compressed):]
	case len(data) == len(uncompressed)+65 && bytes.HasPrefix(data, []byte(uncompressed)):
		data = data[len(uncompressed):]
	}
	if !(len(data) == 33 && (data[0] == 2 || data[0] == 3) || len(data) == 65 && data[0] == 4) {
		return nil, errors.New("expected a secp256k1 SEC1 public key or DER SubjectPublicKeyInfo")
	}
	return secp.ParsePubKey(data)
}

func OwnerFromPublicKey(data []byte) (Address, error) {
	key, err := ParsePublicKey(data)
	if err != nil {
		return Address{}, err
	}
	return Owner(key), nil
}

// LoadPublicKey reads Base64 DER, hex or @path to a binary public key.
func LoadPublicKey(input string) (*secp.PublicKey, error) {
	data, err := loadSignerBytes(input)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(data)
}

// LoadOwner reads Base64 DER, hex or @path to a binary public key.
func LoadOwner(input string) (Address, error) {
	key, err := LoadPublicKey(input)
	if err != nil {
		return Address{}, err
	}
	return Owner(key), nil
}

// Public keys and DER signatures share the same input encodings.
func loadSignerBytes(input string) ([]byte, error) {
	input = strings.TrimSpace(input)
	if path, ok := strings.CutPrefix(input, "@"); ok {
		return os.ReadFile(path)
	}
	if strings.HasPrefix(input, "M") {
		// A DER SEQUENCE starts with 0x30, which always encodes to an initial M.
		encoded := strings.Join(strings.Fields(input), "")
		encoding := base64.StdEncoding.Strict()
		if !strings.HasSuffix(encoded, "=") {
			encoding = encoding.WithPadding(base64.NoPadding)
		}
		return encoding.DecodeString(encoded)
	}
	return hex.DecodeString(strings.TrimPrefix(input, "0x"))
}
