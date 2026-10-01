//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeTimesAndMincoreHypervisor(t *testing.T) {
	testTimesAndMincore(t, []string{"hypervisor"})
}
