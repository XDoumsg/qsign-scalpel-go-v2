//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeAffinityBoundsHypervisor(t *testing.T) { testAffinityBounds(t, []string{"hypervisor"}) }
