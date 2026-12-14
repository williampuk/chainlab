package eth

import (
	"encoding/hex"
	"errors"
	"strings"
)

// ParseAddress accepts 20-byte hex with an optional 0x prefix. Case is ignored.
func ParseAddress(text string) (Address, error) {
	var addr Address
	text = strings.TrimPrefix(text, "0x")
	if len(text) != 40 {
		return addr, errors.New("expected 40 Ethereum hex digits with optional 0x")
	}
	_, err := hex.Decode(addr[:], []byte(text))
	return addr, err
}
