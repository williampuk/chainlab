package transactions

import (
	"os"
	"testing"
)

// Edit the builder and saved transaction rows in eth_test.go, tron_test.go or btc_test.go.
func TestTransactions(t *testing.T) {
	runCases(t, ethCases(t), tronCases(t), btcCases())
}

func TestRawTransactions(t *testing.T) {
	runCases(t, rawETHCases(), rawTRONCases(), rawBTCCases())
}

type namedCase interface {
	caseName() string
	run(*testing.T, bool)
}

func runCases(t *testing.T, eth []ethCase, tron []tronCase, btc []btcCase) {
	t.Helper()
	cases := make([]namedCase, 0, len(eth)+len(tron)+len(btc))
	for _, row := range eth {
		cases = append(cases, row)
	}
	for _, row := range tron {
		cases = append(cases, row)
	}
	for _, row := range btc {
		cases = append(cases, row)
	}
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
