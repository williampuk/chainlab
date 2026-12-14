package tron

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// ParseAddress removes the TRON network prefix for use in a Call.
func ParseAddress(text string) (Address, error) {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	var addr Address
	if len(text) == 34 && text[0] == 'T' {
		// Decode into 21 address bytes followed by four checksum bytes.
		var raw [25]byte
		for i := 0; i < len(text); i++ {
			carry := strings.IndexByte(alphabet, text[i])
			if carry < 0 {
				return addr, errors.New("invalid TRON Base58 character")
			}
			for j := len(raw) - 1; j >= 0; j-- {
				carry += 58 * int(raw[j])
				raw[j] = byte(carry)
				carry >>= 8
			}
			if carry != 0 {
				return addr, errors.New("TRON address overflow")
			}
		}
		first := sha256.Sum256(raw[:21])
		checksum := sha256.Sum256(first[:])
		if raw[0] != 0x41 || !bytes.Equal(raw[21:], checksum[:4]) {
			return addr, errors.New("invalid TRON prefix or checksum")
		}
		return Address(raw[1:21]), nil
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
