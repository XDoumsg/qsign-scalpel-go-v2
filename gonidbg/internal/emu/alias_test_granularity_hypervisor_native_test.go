//go:build cgo && hypervisor && darwin && arm64

package emu

// aliasTestGranularity is the alignment a guest alias range must satisfy on the
// selected engine. The hypervisor maps memory in 16 KiB host pages even though
// the guest works in 4 KiB pages, so alias ranges there are host-page sized.
func aliasTestGranularity() uint64 { return hvPageSize }
