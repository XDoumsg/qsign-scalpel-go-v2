package emulator

import (
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"strings"
	"testing"
)

type identityMapsBackend struct{ d05Backend }

func (b *identityMapsBackend) MemRead(a, n uint64) ([]byte, error) {
	d := make([]byte, n)
	for i := range d {
		d[i] = b.bytes[a+uint64(i)]
	}
	return d, nil
}
func (b *identityMapsBackend) FlushCache() error { return nil }
func TestProcMapsDeletedInodeMatchesStat(t *testing.T) {
	b := &identityMapsBackend{d05Backend: d05Backend{regs: map[emu.Reg]uint64{}, bytes: map[uint64]byte{}}}
	fs := vfs.New("", 1, 1, "test")
	fs.SetFallback(func(p string) ([]byte, bool, error) { return []byte("contents"), p == "/data/a", nil })
	space := memory.NewSpace()
	c := &kernel.Context{B: b, Mem: space, VFS: fs}
	e := &Emulator{be: b, mem: space, kctx: c}
	call := func(n uint64, a ...uint64) int64 {
		t.Helper()
		for i := 0; i < 6; i++ {
			v := uint64(0)
			if i < len(a) {
				v = a[i]
			}
			b.RegWrite(emu.Reg(int(emu.RegX0)+i), v)
		}
		b.RegWrite(emu.RegX8, n)
		c.Dispatch()
		return int64(b.regs[emu.RegX0])
	}
	b.MemWrite(0x1000, []byte("/data/a\x00"))
	fd := call(kernel.SYS_openat, ^uint64(99), 0x1000, 0)
	if fd < 0 {
		t.Fatal(fd)
	}
	if r := call(kernel.SYS_fstat, uint64(fd), 0x2000); r != 0 {
		t.Fatal(r)
	}
	inode := b.word(0x2008)
	if inode == 0 {
		t.Fatal("zero inode")
	}
	addr := call(kernel.SYS_mmap, 0, 4096, 1, 2, uint64(fd), 0)
	if addr < 0 {
		t.Fatal(addr)
	}
	if r := call(kernel.SYS_unlinkat, ^uint64(99), 0x1000); r != 0 {
		t.Fatal(r)
	}
	call(kernel.SYS_close, uint64(fd))
	want := fmt.Sprintf("%08x-%08x r--p 00000000 00:00 %d /data/a (deleted)", addr, addr+4096, inode)
	if text := e.ProcMaps(); !strings.Contains(text, want) {
		t.Fatalf("want %s in %s", want, text)
	}
}
