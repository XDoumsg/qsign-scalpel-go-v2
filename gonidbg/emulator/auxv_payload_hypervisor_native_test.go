//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeAuxvPayloadHypervisor(t *testing.T) { testAuxvPayload(t, []string{"hypervisor"}) }
