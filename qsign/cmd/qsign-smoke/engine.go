package main

import (
	"os"
	"strings"
)

// QSIGN_ENGINE selects the engine for sign/energy smoke runs. Unknown values
// are passed to the emulator to produce its normal unsupported-engine error.
func smokeEngine() string {
	if v := strings.TrimSpace(os.Getenv("QSIGN_ENGINE")); v != "" {
		return v
	}
	return "unicorn"
}
