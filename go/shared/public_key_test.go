package shared

import (
	"encoding/hex"
	"os"
	"testing"
)

func TestSignerOwner(t *testing.T) {
	const x = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	const y = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	const der = "3056301006072a8648ce3d020106052b8104000a03420004" + x + y
	data, _ := hex.DecodeString(der)
	const b64 = "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEeb5mfvncu6xVoGKVzocLBwKb/NstzijZWfKBWxb4F5hIOtp3JqPEZV2k+/wOEQio/Re0SKaFVBmcR9CP+xDUuA=="
	path := t.TempDir() + "/public.der"
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"@" + path, der, b64, b64[:40] + "\n" + b64[40:len(b64)-2], "0x02" + x, "04" + x + y, "3036301006072a8648ce3d020106052b8104000a03220002" + x} {
		addr, err := LoadOwner(input)
		if err != nil || hex.EncodeToString(addr[:]) != "7e5f4552091a69125d5dfcb7b8c2659029395bdf" {
			t.Fatalf("%x %v", addr, err)
		}
	}
	data[19]++
	for _, bad := range []string{hex.EncodeToString(data), der + "00", "02" + x[:62], "04" + x + x, "zz", "MFY!", "MA=="} {
		if _, err := LoadOwner(bad); err == nil {
			t.Fatal("accepted invalid key")
		}
	}
}
