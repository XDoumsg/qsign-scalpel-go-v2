package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestSocketReadPathsDoNotReportFalseEOF(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.Mem.Map(0x1000, 4096, 3, "iov")
	c.fdTable()[3] = &openFile{chardev: true, socket: &socketState{}}
	var iov [16]byte
	binary.LittleEndian.PutUint64(iov[:], 0x1100)
	binary.LittleEndian.PutUint64(iov[8:], 8)
	b.MemWrite(0x1000, iov[:])
	for _, tc := range []struct {
		h Handler
		a [6]uint64
	}{{sysRead, [6]uint64{3, 0x1100, 8}}, {sysReadv, [6]uint64{3, 0x1000, 1}}, {sysRecvfrom, [6]uint64{3, 0x1100, 8}}} {
		if got := tc.h(c, tc.a); got != -EAGAIN {
			t.Fatalf("no peer returned %d", got)
		}
	}
	if got := sysRead(c, [6]uint64{3, 0, 0}); got != 0 {
		t.Fatal(got)
	}
}
