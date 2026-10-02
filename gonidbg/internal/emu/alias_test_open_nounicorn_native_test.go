//go:build cgo && (dynarmic || hypervisor) && !unicorn

package emu

func openUnicornBuilt() (Backend, error) { return nil, errEngineNotBuilt("unicorn") }
