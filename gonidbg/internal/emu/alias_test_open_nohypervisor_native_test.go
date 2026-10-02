//go:build cgo && (unicorn || dynarmic) && !(hypervisor && darwin && arm64)

package emu

func openHypervisorBuilt() (Backend, error) { return nil, errEngineNotBuilt("hypervisor") }
