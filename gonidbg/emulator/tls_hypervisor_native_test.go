//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeFiberTLSAndErrnoHypervisor(t *testing.T) {
	testFiberTLSAndErrno(t, []string{"hypervisor"})
}
