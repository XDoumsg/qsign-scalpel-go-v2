//go:build cgo && !(hypervisor && darwin && arm64)

package emu

const builtHypervisor = false
