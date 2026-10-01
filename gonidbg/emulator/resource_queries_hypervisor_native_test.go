//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeResourceQueryBoundsHypervisor(t *testing.T) {
	testResourceQueryBounds(t, []string{"hypervisor"})
}
