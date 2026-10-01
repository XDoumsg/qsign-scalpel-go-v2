//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNIByteArrayRegionsHypervisor(t *testing.T) {
	testJNIByteArrayRegions(t, []string{"hypervisor"})
}
