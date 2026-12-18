package transactions

import (
	"os"
	"testing"
)

type namedCase interface {
	caseName() string
	run(*testing.T, bool)
}

func runCases[T namedCase](t *testing.T, cases []T) {
	t.Helper()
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
