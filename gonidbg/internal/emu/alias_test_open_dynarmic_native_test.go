//go:build cgo && dynarmic

package emu

func openDynarmicBuilt() (Backend, error) { return newDynarmicBackend() }
