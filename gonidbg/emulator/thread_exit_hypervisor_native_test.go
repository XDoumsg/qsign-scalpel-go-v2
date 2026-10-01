//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeWorkerExitHypervisor(t *testing.T) { testWorkerExit(t, []string{"hypervisor"}) }
func TestNativeWorkerClearChildTIDHypervisor(t *testing.T) {
	testWorkerClearChildTID(t, []string{"hypervisor"})
}
