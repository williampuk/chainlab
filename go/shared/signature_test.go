package shared

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Independent high-S signatures for the public secp256k1 test key with scalar 1.
// ETH has a DER sign-padding byte on R. TRON has a 31-byte R.
func TestLoadSignature(t *testing.T) {
	owner, err := LoadOwner("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ digest, der, compact string }{
		{
			"2d528347e833165d42d61f2772aad8c80e7dfe046e3d074465b8a74e5421a3b0",
			"MEYCIQDBxxYL7oGYydQYd16rz8JXf9KpjTBX1apdg37oamtK3QIhANBs4zBEgiQ1VN07E2IQI/pVrYosVDHdRbR3nL5+66px",
			"c1c7160bee8198c9d418775eabcfc2577fd2a98d3057d5aa5d837ee86a6b4add2f931ccfbb7ddbcaab22c4ec9defdc04650152ba5b16c2f60b5ac1ce514a96d000",
		},
		{
			"1ed26172cb0112c8bb148e14f9ad0cb90d93c5988933046e3f710122406373ca",
			"MEQCHwYgqXa6di5Wd7YFK8V1ZlFl0rxUit0GOpKtLYlC5rQCIQDKdh6d8PcPW5iq/bqi1C1SwTdE8HX56zvrAiCVay4FgA==",
			"000620a976ba762e5677b6052bc575665165d2bc548add063a92ad2d8942e6b43589e1620f08f0a4675502455d2bd2abf97797f6394eb4ffd4d03df765083bc101",
		},
	} {
		digest, err := hex.DecodeString(tc.digest)
		if err != nil {
			t.Fatal(err)
		}
		hash := [32]byte(digest)
		der, err := base64.StdEncoding.DecodeString(tc.der)
		if err != nil {
			t.Fatal(err)
		}
		encoded := hex.EncodeToString(der)
		for _, input := range []string{tc.der, strings.TrimRight(tc.der, "="), encoded, "0x" + encoded} {
			sig, err := LoadSignature(owner, hash, "", input)
			if err != nil || hex.EncodeToString(sig) != tc.compact {
				t.Fatalf("converted signature %x: %v", sig, err)
			}
		}
		sig, err := LoadSignature(owner, hash, tc.compact, "")
		if err != nil || hex.EncodeToString(sig) != tc.compact {
			t.Fatalf("compact signature %x: %v", sig, err)
		}
		for _, bad := range []string{"", "ME!", "3006020100020100", encoded + "00", encoded[:len(encoded)-2]} {
			if _, err := LoadSignature(owner, hash, "", bad); err == nil {
				t.Fatalf("accepted invalid DER %q", bad)
			}
		}
		if _, err := LoadSignature(owner, hash, tc.compact, tc.der); err == nil {
			t.Fatal("accepted conflicting inputs")
		}
		if _, err := LoadSignature(Address{}, hash, "", tc.der); err == nil {
			t.Fatal("accepted wrong owner")
		}
		hash[0] ^= 1
		if _, err := LoadSignature(owner, hash, "", tc.der); err == nil {
			t.Fatal("accepted wrong digest")
		}
	}
}
