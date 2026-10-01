//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNIArrayCommitHypervisor(t *testing.T) { testJNIArrayCommit(t, []string{"hypervisor"}) }
