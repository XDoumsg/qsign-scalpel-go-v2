//go:build darwin

package api

import (
	"os"

	"golang.org/x/sys/unix"
)

func physicalMemoryBytes() (int64, bool) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", os.Getpid())
	if err != nil || info == nil {
		return 0, false
	}
	if info.Eproc.Xrssize <= 0 {
		return 0, false
	}
	return int64(info.Eproc.Xrssize) * int64(os.Getpagesize()), true
}
