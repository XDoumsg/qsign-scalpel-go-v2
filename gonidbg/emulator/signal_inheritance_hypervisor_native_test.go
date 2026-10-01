//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeSignalMaskInheritanceHypervisor(t *testing.T) {
	testSignalMaskInheritance(t, []string{"hypervisor"})
}
