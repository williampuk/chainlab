package transactions

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testnet string

const (
	testnet4 testnet = "https://mempool.space/testnet4/api/tx"
	sepolia  testnet = "https://ethereum-sepolia-rpc.publicnode.com"
	shasta   testnet = "https://api.shasta.trongrid.io/wallet/broadcasthex"
)

// Only submit the verified wire bytes. Never follow redirects or retry a POST.
func (n testnet) submit(wire []byte, txID string) error {
	if len(txID) != 64 || len(wire) == 0 {
		return fmt.Errorf("missing signed bytes or transaction ID")
	}
	encoded := hex.EncodeToString(wire)
	var request map[string]any
	switch n {
	case testnet4:
		// Esplora accepts plain hex.
	case sepolia:
		request = map[string]any{"jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": []string{"0x" + encoded}}
	case shasta:
		request = map[string]any{"transaction": encoded}
	default:
		return fmt.Errorf("unknown testnet")
	}
	contentType, data := "text/plain", []byte(encoded)
	if request != nil {
		contentType = "application/json"
		var err error
		data, err = json.Marshal(request)
		if err != nil {
			return err
		}
	}
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Post(string(n), contentType, bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("broadcast HTTP %s: %s", resp.Status, body)
	}
	return n.checkResponse(body, txID)
}

func (n testnet) checkResponse(body []byte, txID string) error {
	if n == testnet4 {
		if strings.TrimSpace(string(body)) != txID {
			return fmt.Errorf("unexpected Bitcoin transaction ID: %s", body)
		}
		return nil
	}
	var reply struct {
		Result any
		Error  any
		TxID   string
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return err
	}
	if reply.Error == nil {
		switch n {
		case sepolia:
			if id, ok := reply.Result.(string); ok && strings.EqualFold(id, "0x"+txID) {
				return nil
			}
		case shasta:
			if reply.Result == true && strings.EqualFold(reply.TxID, txID) {
				return nil
			}
		}
	}
	return fmt.Errorf("node did not confirm submission of %s: %s", txID, body)
}

// A successful HTTP response alone does not confirm the submitted transaction.
func TestBroadcastResponses(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		network  testnet
		body     string
		accepted bool
	}{
		{testnet4, id, true},
		{testnet4, "wrong", false},
		{sepolia, `{"result":"0x` + id + `"}`, true},
		{sepolia, `{"error":{"message":"nonce too low"}}`, false},
		{sepolia, `{"result":"0x` + strings.Repeat("cd", 32) + `"}`, false},
		{shasta, `{"result":true,"txid":"` + id + `"}`, true},
		{shasta, `{"result":false,"txid":"` + id + `","code":"TAPOS_ERROR"}`, false},
		{shasta, `{"result":true,"txid":"wrong"}`, false},
		{shasta, `{"Error":"invalid transaction"}`, false},
	} {
		if err := tc.network.checkResponse([]byte(tc.body), id); (err == nil) != tc.accepted {
			t.Errorf("unexpected broadcast result for %s: %v", tc.body, err)
		}
	}
}
