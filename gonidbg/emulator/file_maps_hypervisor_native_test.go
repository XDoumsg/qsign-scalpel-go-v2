//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeFileMmapProcMapsHypervisor(t *testing.T) {
	testFileMmapProcMaps(t, []string{"hypervisor"})
}
