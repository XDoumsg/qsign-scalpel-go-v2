//go:build cgo && !(hypervisor && darwin && arm64)

package emu

func openHypervisorBuilt() (Backend, error) { return nil, errEngineNotBuilt("hypervisor") }
