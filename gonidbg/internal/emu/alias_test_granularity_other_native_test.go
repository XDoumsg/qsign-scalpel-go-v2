//go:build cgo && !(hypervisor && darwin && arm64)

package emu

// aliasTestGranularity is the alignment a guest alias range must satisfy on the
// selected engine; unicorn and dynarmic alias at the 4 KiB guest page.
func aliasTestGranularity() uint64 { return 0x1000 }
