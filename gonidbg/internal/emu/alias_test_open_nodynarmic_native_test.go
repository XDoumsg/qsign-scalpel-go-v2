//go:build cgo && (unicorn || hypervisor) && !dynarmic

package emu

func openDynarmicBuilt() (Backend, error) { return nil, errEngineNotBuilt("dynarmic") }
