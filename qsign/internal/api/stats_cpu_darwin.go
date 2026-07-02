//go:build darwin

package api

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

func systemLoadAverage() (cpuLoadAverage, bool) {
	raw, err := unix.SysctlRaw("vm.loadavg")
	if err != nil || len(raw) < 20 {
		return cpuLoadAverage{}, false
	}
	scaleOffset := 16
	if len(raw) < scaleOffset+4 {
		return cpuLoadAverage{}, false
	}
	scale := binary.LittleEndian.Uint32(raw[scaleOffset : scaleOffset+4])
	if scale == 0 {
		return cpuLoadAverage{}, false
	}
	divisor := float64(scale)
	return cpuLoadAverage{
		Last1Minute:   float64(binary.LittleEndian.Uint32(raw[0:4])) / divisor,
		Last5Minutes:  float64(binary.LittleEndian.Uint32(raw[4:8])) / divisor,
		Last15Minutes: float64(binary.LittleEndian.Uint32(raw[8:12])) / divisor,
	}, true
}
