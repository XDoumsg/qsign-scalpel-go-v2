//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNIWeakReferencesHypervisor(t *testing.T) {
	testJNIWeakReferences(t, []string{"hypervisor"})
}
