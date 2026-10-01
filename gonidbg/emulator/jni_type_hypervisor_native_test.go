//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNITypeRelationsHypervisor(t *testing.T) {
	testJNITypeRelations(t, []string{"hypervisor"})
}
