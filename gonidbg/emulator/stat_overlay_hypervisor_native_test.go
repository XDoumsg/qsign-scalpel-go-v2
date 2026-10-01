//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeStatWritableOverlayHypervisor(t *testing.T) {
	testStatWritableOverlay(t, []string{"hypervisor"})
}
