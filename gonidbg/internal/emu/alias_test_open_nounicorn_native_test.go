//go:build cgo && !unicorn

package emu

func openUnicornBuilt() (Backend, error) { return nil, errEngineNotBuilt("unicorn") }
