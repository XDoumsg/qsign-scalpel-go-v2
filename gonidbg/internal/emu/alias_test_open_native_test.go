//go:build cgo && (unicorn || dynarmic || hypervisor)

package emu

import "fmt"

func errEngineNotBuilt(name string) error {
	return fmt.Errorf("engine %q was not compiled into this test binary", name)
}

func openEngine(name string) (Backend, error) {
	switch name {
	case "unicorn":
		return openUnicornBuilt()
	case "dynarmic":
		return openDynarmicBuilt()
	case "hypervisor":
		return openHypervisorBuilt()
	}
	return nil, fmt.Errorf("unknown engine %q", name)
}
