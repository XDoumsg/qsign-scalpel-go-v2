//go:build cgo && (unicorn || dynarmic || hypervisor)

package emu

import (
	"fmt"
	"os"
)

// engineBuilt reports whether a backend was compiled into this test binary.
// The build tags decide this, so it cannot be probed at runtime.
func engineBuilt(name string) bool {
	switch name {
	case "unicorn":
		return builtUnicorn
	case "dynarmic":
		return builtDynarmic
	case "hypervisor":
		return builtHypervisor
	}
	return false
}

// defaultAliasTestEngine picks the reference engine when several are compiled
// in. unicorn has the simplest memory model, so it is the baseline the others
// are compared against.
func defaultAliasTestEngine() string {
	for _, name := range []string{"unicorn", "dynarmic", "hypervisor"} {
		if engineBuilt(name) {
			return name
		}
	}
	return ""
}

// newBackendForAliasTest returns the backend named by GONIDBG_ENGINE, or the
// default one. Asking for an engine that was not built is an error rather than a
// silent fallback: a fallback would let a test claim coverage it never had.
func newBackendForAliasTest() (Backend, error) {
	name := os.Getenv("GONIDBG_ENGINE")
	if name == "" {
		name = defaultAliasTestEngine()
	}
	if name == "" {
		return nil, fmt.Errorf("no emulator backend compiled into this test binary")
	}
	return openEngine(name)
}
