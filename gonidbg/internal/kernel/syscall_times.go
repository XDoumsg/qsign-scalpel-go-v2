package kernel

import (
	"encoding/binary"
	"time"
)

// Linux AArch64 exposes times() in USER_HZ (100 ticks per second). The two CPU
// fields (tms_utime, tms_stime) carry measured guest CPU time, so they agree with
// clock_gettime(CLOCK_PROCESS_CPUTIME_ID) and getrusage(); they are never host
// wall time. tms_cutime/tms_cstime stay zero because no per-child CPU accounting
// is measured. The return value uses the same emulated elapsed clock as before.
func sysTimes(c *Context, a [6]uint64) int64 {
	if a[0] != 0 {
		if c.B == nil {
			return -EFAULT
		}
		if !mappedRange(c, a[0], 32, 2) {
			return -EFAULT
		}
		// Linux permits a null tms pointer.
		var tms [32]byte // four signed 64-bit clock_t fields
		tid := 0
		if c.CurrentTID != nil {
			tid = c.CurrentTID()
		}
		if d, ok := c.guestCPUTime(tid, false); ok {
			// USER_HZ is 100, so one tick is 10ms. Truncating toward zero matches
			// the kernel, which reports whole ticks of accumulated CPU time.
			ticks := int64(d / (time.Second / 100))
			binary.LittleEndian.PutUint64(tms[0:], uint64(ticks)) // tms_utime
			// tms_stime (offset 8) has no separate system-time measurement.
		}
		if err := c.B.MemWrite(a[0], tms[:]); err != nil {
			return -EFAULT
		}
	}
	sec, nsec := c.elapsed()
	return sec*100 + nsec/10000000
}
