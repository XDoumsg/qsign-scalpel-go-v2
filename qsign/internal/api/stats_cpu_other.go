//go:build !darwin && !linux

package api

func systemLoadAverage() (cpuLoadAverage, bool) {
	return cpuLoadAverage{}, false
}
