//go:build linux

package api

import (
	"os"
	"strconv"
	"strings"
)

func systemLoadAverage() (cpuLoadAverage, bool) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return cpuLoadAverage{}, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return cpuLoadAverage{}, false
	}
	last1, err1 := strconv.ParseFloat(fields[0], 64)
	last5, err5 := strconv.ParseFloat(fields[1], 64)
	last15, err15 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err5 != nil || err15 != nil {
		return cpuLoadAverage{}, false
	}
	return cpuLoadAverage{Last1Minute: last1, Last5Minutes: last5, Last15Minutes: last15}, true
}
