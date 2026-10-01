//go:build hypervisor && darwin && arm64

package emu

import (
	"strings"
	"testing"
)

// Exercise both entitled hosts and denied hosts without disguising a denied
// initialization as a successful guest execution. Retry verifies cleanup of
// the single-instance guard after failed initialization or successful Close.
func TestHypervisorInitializationRetry(t *testing.T) {
	for i := 0; i < 2; i++ {
		b, err := newHypervisorBackend()
		if err != nil {
			if strings.Contains(err.Error(), "only one instance") {
				t.Fatalf("attempt %d leaked instance guard: %v", i, err)
			}
			if !strings.Contains(err.Error(), "initialize:") && !strings.Contains(err.Error(), "not exported") {
				t.Fatalf("unexpected init error: %v", err)
			}
			t.Logf("attempt %d initialization unavailable: %v", i, err)
			continue
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
