//go:build !darwin && !linux && !windows

package api

func physicalMemoryBytes() (int64, bool) {
	return 0, false
}
