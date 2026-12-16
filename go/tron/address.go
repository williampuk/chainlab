package tron

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/fbsobreira/gotron-sdk/pkg/address"
)

// ParseAddress removes the TRON network prefix for use in a Call.
func ParseAddress(text string) (Address, error) {
	var addr Address
	if len(text) == address.AddressLengthBase58 && text[0] == 'T' {
		raw, err := address.Base58ToAddress(text)
		if err != nil || len(raw) != address.AddressLength || raw[0] != address.TronBytePrefix {
			return addr, errors.New("invalid TRON address or checksum")
		}
		return Address(raw[1:]), nil
	}
	text = strings.TrimPrefix(text, "0x")
	if len(text) == 42 {
		text = strings.TrimPrefix(text, "41")
	}
	if len(text) != 40 {
		return addr, errors.New("expected a T address, 41-prefixed TRON hex or 20-byte hex")
	}
	_, err := hex.Decode(addr[:], []byte(text))
	return addr, err
}
