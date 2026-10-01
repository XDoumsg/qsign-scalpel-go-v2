//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNIStringRegionsHypervisor(t *testing.T) {
	testJNIStringRegions(t, []string{"hypervisor"})
}
