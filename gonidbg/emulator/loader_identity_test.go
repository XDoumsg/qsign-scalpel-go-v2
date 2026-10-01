package emulator

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

type loaderIdentityBackend struct{ identityMapsBackend }

func (b *loaderIdentityBackend) MemProtect(uint64, uint64, int) error { return nil }

// Two real ELF PT_LOAD entries exercise LoadModule, offsets and the VFS bridge
// without a native engine or an external binary fixture.
func loaderIdentityELF() []byte {
	d := make([]byte, 8192)
	copy(d, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	put16 := func(o int, v uint16) { binary.LittleEndian.PutUint16(d[o:], v) }
	put32 := func(o int, v uint32) { binary.LittleEndian.PutUint32(d[o:], v) }
	put64 := func(o int, v uint64) { binary.LittleEndian.PutUint64(d[o:], v) }
	put16(16, 3)
	put16(18, 183)
	put32(20, 1)
	put64(32, 64)
	put16(52, 64)
	put16(54, 56)
	put16(56, 2)
	for i := 0; i < 2; i++ {
		o := 64 + i*56
		put32(o, 1)
		put32(o+4, 5)
		put64(o+8, uint64(i)*4096)
		put64(o+16, uint64(i)*8192)
		put64(o+32, 4096)
		put64(o+40, 4096)
		put64(o+48, 4096)
	}
	return d
}

func TestLoaderGuestFileIdentity(t *testing.T) {
	for _, mode := range []string{"registered", "load-first", "missing", "denied", "basename", "relative"} {
		t.Run(mode, func(t *testing.T) {
			raw := loaderIdentityELF()
			host := filepath.Join(t.TempDir(), "host-private.so")
			if err := os.WriteFile(host, raw, 0600); err != nil {
				t.Fatal(err)
			}
			guest := "/data/app/libtest.so"
			b := &loaderIdentityBackend{identityMapsBackend{d05Backend{regs: map[emu.Reg]uint64{}, bytes: map[uint64]byte{}}}}
			fs := vfs.New("", 1, 1, "test")
			fs.SetFallback(func(p string) ([]byte, bool, error) {
				if p != guest || mode == "missing" {
					return nil, false, nil
				}
				if mode == "denied" {
					return nil, true, syscall.EACCES
				}
				return raw, true, nil
			})
			space := memory.NewSpace()
			c := &kernel.Context{B: b, Mem: space, VFS: fs}
			e := &Emulator{be: b, mem: space, kctx: c, nextBase: 0x10000, syms: map[string]uint64{}}
			e.cfg.ModuleGuestPath = func(string) string {
				if mode == "basename" {
					return ""
				}
				if mode == "relative" {
					return "libtest.so"
				}
				return guest
			}
			call := func(n uint64, a ...uint64) int64 {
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
			b.MemWrite(0x1000, []byte(guest+"\x00"))
			var fd int64
			if mode == "registered" {
				fd = call(kernel.SYS_openat, ^uint64(99), 0x1000)
				if fd < 0 {
					t.Fatal(fd)
				}
			}
			m, err := e.LoadModule(host, "libtest.so")
			if err != nil {
				t.Fatal(err)
			}
			text := e.ProcMaps()
			if strings.Contains(text, host) || strings.Contains(text, "host-private") {
				t.Fatal(text)
			}
			if mode == "load-first" {
				fd = call(kernel.SYS_openat, ^uint64(99), 0x1000)
				if fd < 0 {
					t.Fatal(fd)
				}
			}
			if mode != "registered" && mode != "load-first" {
				if m.fileIdentity != nil || !strings.Contains(text, "00:00 0 ") {
					t.Fatal(text)
				}
				return
			}
			if r := call(kernel.SYS_fstat, uint64(fd), 0x3000); r != 0 {
				t.Fatal(r)
			}
			ino := b.word(0x3008)
			for _, offset := range []uint64{0, 4096} {
				if !strings.Contains(text, fmt.Sprintf("%08x 00:00 %d %s\n", offset, ino, guest)) || ino == 0 {
					t.Fatal(text)
				}
			}
			if r := call(kernel.SYS_newfstatat, ^uint64(99), 0x1000, 0x3000); r != 0 || b.word(0x3008) != ino {
				t.Fatal("stat identity", r)
			}
			if r := call(kernel.SYS_statx, ^uint64(99), 0x1000, 0, 0x7ff, 0x3000); r != 0 || b.word(0x3020) != ino {
				t.Fatal("statx identity", r)
			}
			if _, _, _, _, ok := c.FileMappingIdentityAt(m.Base); ok {
				t.Fatal("loader acquired mmap refill backing")
			}
			b.MemWrite(0x2000, []byte("/data/app/moved.so\x00"))
			if r := call(kernel.SYS_renameat, ^uint64(99), 0x1000, ^uint64(99), 0x2000); r != 0 {
				t.Fatal(r)
			}
			if !strings.Contains(e.ProcMaps(), fmt.Sprintf("00:00 %d /data/app/moved.so\n", ino)) {
				t.Fatal(e.ProcMaps())
			}
			if r := call(kernel.SYS_unlinkat, ^uint64(99), 0x2000); r != 0 {
				t.Fatal(r)
			}
			call(kernel.SYS_close, uint64(fd))
			fresh := call(kernel.SYS_openat, ^uint64(99), 0x2000, 0x42)
			if fresh < 0 {
				t.Fatal(fresh)
			}
			if r := call(kernel.SYS_fstat, uint64(fresh), 0x3000); r != 0 || b.word(0x3008) == ino {
				t.Fatal("recreated inode", r)
			}
			if !strings.Contains(e.ProcMaps(), fmt.Sprintf("00:00 %d /data/app/moved.so (deleted)\n", ino)) {
				t.Fatal(e.ProcMaps())
			}
			if r := call(kernel.SYS_munmap, m.Base, 4096); r != 0 {
				t.Fatal(r)
			}
			if strings.Contains(e.ProcMaps(), fmt.Sprintf("%08x-", m.Base)) {
				t.Fatal(e.ProcMaps())
			}
		})
	}
}
