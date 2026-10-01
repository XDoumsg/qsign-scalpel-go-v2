package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestRegularReadFaultPreservesOffset(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 4096, 1, "readonly"); err != nil {
		t.Fatal(err)
	}
	f := &openFile{data: []byte("abc")}
	c.fdTable()[3] = f
	if got := sysRead(c, [6]uint64{3, 0x1000, 3}); got != -EFAULT || f.pos != 0 {
		t.Fatalf("read=%d offset=%d", got, f.pos)
	}
	if err := c.Mem.Protect(0x1000, 4096, 3); err != nil {
		t.Fatal(err)
	}
	c.B = &pipeReadFaultBackend{b}
	if got := sysRead(c, [6]uint64{3, 0x1000, 3}); got != -EFAULT || f.pos != 0 {
		t.Fatal("backend write error advanced fd")
	}
	c.B = b
	if got := sysRead(c, [6]uint64{3, 0x1000, ^uint64(0)}); got != 3 || f.pos != 3 {
		t.Fatal("large request incorrectly treated as EOF", got)
	}
	c.fdTable()[4] = &openFile{dir: true}
	if got := sysRead(c, [6]uint64{4, 0x1000, 1}); got != -21 {
		t.Fatal(got)
	}
	if got := sysClose(c, [6]uint64{3}); got != 0 {
		t.Fatal(got)
	}
	if got := sysClose(c, [6]uint64{3}); got != -EBADF {
		t.Fatal(got)
	}
}
