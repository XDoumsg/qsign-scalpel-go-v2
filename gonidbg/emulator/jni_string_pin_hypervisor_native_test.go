//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNIStringPinHypervisor(t *testing.T) { testJNIStringPin(t, []string{"hypervisor"}) }
