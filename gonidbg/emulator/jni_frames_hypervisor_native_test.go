//go:build unicorn && dynarmic && hypervisor && darwin && arm64

package emulator

import "testing"

func TestNativeJNILocalFramesHypervisor(t *testing.T) { testJNILocalFrames(t, []string{"hypervisor"}) }
