//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativePHDRBridgeCallbacksHypervisor(t *testing.T) {
	testPHDRBridgeCallbacks(t, []string{"hypervisor"})
}
