//go:build cgo && unicorn

package emu

func openUnicornBuilt() (Backend, error) { return newUnicornBackend() }
