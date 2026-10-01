package kernel

import (
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
)

func TestMremapAnonymousResizeAndMove(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	a := uint64(sysMmap(c, [6]uint64{0, 4096, 3, 0x22}))
	signalPut(t, b, a, 0x12345678)
	if got := sysMremap(c, [6]uint64{a, 4096, 8192}); got != int64(a) {
		t.Fatal(got)
	}
	if got := signalGet(t, b, a); got != 0x12345678 {
		t.Fatal(got)
	}
	if got := sysMremap(c, [6]uint64{a, 8192, 4096}); got != int64(a) {
		t.Fatal(got)
	}
	if _, ok := c.Mem.Find(a + 4096); ok {
		t.Fatal("shrink retained tail")
	}
	if err := c.Mem.Map(a+4096, 4096, 1, "blocker"); err != nil {
		t.Fatal(err)
	}
	if got := sysMremap(c, [6]uint64{a, 4096, 8192}); got != -12 {
		t.Fatal(got)
	}
	moved := sysMremap(c, [6]uint64{a, 4096, 8192, 1})
	if moved < 0 || moved == int64(a) {
		t.Fatal(moved)
	}
	if _, ok := c.Mem.Find(a); ok {
		t.Fatal("old range retained")
	}
	if got := signalGet(t, b, uint64(moved)); got != 0x12345678 {
		t.Fatal(got)
	}
	if got := signalGet(t, b, uint64(moved)+4096); got != 0 {
		t.Fatal(got)
	}
	if r, ok := c.Mem.Find(uint64(moved)); !ok || r.Prot != 3 || r.Size != 8192 {
		t.Fatal(r, ok)
	}
}

func TestMremapRejectsUnsupportedWithoutMutation(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	a := uint64(sysMmap(c, [6]uint64{0, 4096, 3, 0x22}))
	for _, tc := range []struct {
		args [6]uint64
		want int64
	}{
		{[6]uint64{a + 1, 4096, 8192}, -EINVAL},
		{[6]uint64{a, 4096, 0}, -EINVAL},
		{[6]uint64{a, 4096, 8192, 8}, -EINVAL},
		{[6]uint64{a, 4096, 8192, 2}, -EINVAL},
		{[6]uint64{a, 4096, 8192, 3, a + 4096}, -ENOSYS},
		{[6]uint64{a, 0, 8192, 1}, -ENOSYS},
		{[6]uint64{a, 8192, 12288, 1}, -EFAULT},
	} {
		if got := sysMremap(c, tc.args); got != tc.want {
			t.Fatalf("%v: %d", tc.args, got)
		}
	}
	if r, ok := c.Mem.Find(a); !ok || r.Size != 4096 {
		t.Fatal(r, ok)
	}
	c.fileMappings = append(c.fileMappings, privateFileMapping{addr: a, end: a + 4096, file: &openFile{}})
	if got := sysMremap(c, [6]uint64{a, 4096, 8192, 1}); got != -ENOSYS {
		t.Fatal(got)
	}
	if got := sysMremap(&Context{}, [6]uint64{a, 4096, 8192, 1}); got != -EFAULT {
		t.Fatal(got)
	}
}

func TestMremapMapFailurePreservesSource(t *testing.T) {
	b := &mmapBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	a := uint64(sysMmap(c, [6]uint64{0, 4096, 3, 0x22}))
	b.fail = true
	if got := sysMremap(c, [6]uint64{a, 4096, 8192, 1}); got != -12 {
		t.Fatal(got)
	}
	if len(c.Mem.Regions()) != 1 || c.Mem.Regions()[0].Size != 4096 {
		t.Fatal(c.Mem.Regions())
	}
}
