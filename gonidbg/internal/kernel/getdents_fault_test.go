package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestGetdentsFaultPreservesCursor(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x1000, 4096, 1, "readonly"); err != nil {
		t.Fatal(err)
	}
	f := &openFile{dir: true}
	c.fdTable()[3] = f
	if got := sysGetdents64(c, [6]uint64{3, 0x1000, 4096}); got != -EFAULT || f.pos != 0 {
		t.Fatalf("ret %d cursor %d", got, f.pos)
	}
	if err := c.Mem.Protect(0x1000, 4096, 3); err != nil {
		t.Fatal(err)
	}
	c.B = &pipeReadFaultBackend{b}
	if got := sysGetdents64(c, [6]uint64{3, 0x1000, 4096}); got != -EFAULT || f.pos != 0 {
		t.Fatal("backend error consumed entries")
	}
	c.B = b
	if got := sysGetdents64(c, [6]uint64{3, 0x1000, 4096}); got <= 0 || f.pos != got {
		t.Fatal("retry did not return entries", got)
	}
}
