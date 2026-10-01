package kernel

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestMremapPrivateFileResizeMoveAndRefill(t *testing.T) {
	for _, move := range []bool{false, true} {
		name := "in-place"
		if move {
			name = "maymove"
		}
		t.Run(name, func(t *testing.T) {
			b := newTestBackend()
			c := &Context{B: b, Mem: memory.NewSpace()}
			data := make([]byte, 3*4096+19)
			for i := range data {
				data[i] = byte(i/4096 + 1)
			}
			obj := c.newFileObject("/original", data)
			f := &openFile{path: "/original", object: obj, pos: 23}
			c.fdTable()[7] = f
			raw := sysMmap(c, [6]uint64{0, 8192, 3, mapPrivate, 7, 4096})
			if raw < 0 {
				t.Fatal(raw)
			}
			a := uint64(raw)
			// Shrink removes only the tail metadata; dirtied surviving bytes stay private.
			dirty := bytes.Repeat([]byte{0xdd}, 4096)
			if err := b.MemWrite(a, dirty); err != nil {
				t.Fatal(err)
			}
			if ret := sysMremap(c, [6]uint64{a, 8192, 4096}); ret != raw {
				t.Fatal(ret)
			}
			if c.fileBacking(a+4096) != nil {
				t.Fatal("shrunken tail retained backing")
			}
			if ret := sysClose(c, [6]uint64{7}); ret != 0 {
				t.Fatal(ret)
			}
			c.fdTable()[7] = &openFile{path: "/replacement", data: bytes.Repeat([]byte{0xee}, 16384)}
			obj.path, obj.deleted = "/renamed", true
			obj.data[8192] = 0x77 // Growth and later DONTNEED observe the retained inode.
			if move {
				if err := c.Mem.Map(a+4096, 4096, 1, "blocker"); err != nil {
					t.Fatal(err)
				}
				if ret := sysMremap(c, [6]uint64{a, 4096, 16384}); ret != -12 {
					t.Fatal(ret)
				}
			}
			dst := sysMremap(c, [6]uint64{a, 4096, 16384, 1})
			if dst < 0 || (move && dst == raw) || (!move && dst != raw) {
				t.Fatal(dst)
			}
			d := uint64(dst)
			want := make([]byte, 16384)
			copy(want, dirty)
			copy(want[4096:], obj.data[8192:])
			got, err := b.MemRead(d, 16384)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("dirty copy/growth bytes differ: %v", err)
			}
			if r, ok := c.Mem.Find(d); !ok || r.Size != 16384 || r.Prot != 3 {
				t.Fatal(r, ok)
			}
			for off := uint64(0); off < 16384; off += 4096 {
				path, offset, inode, deleted, ok := c.FileMappingIdentityAt(d + off)
				if !ok || path != "/renamed" || offset != 4096+off || inode != obj.inode || !deleted {
					t.Fatalf("identity %q %d %d %v %v", path, offset, inode, deleted, ok)
				}
			}
			if move && c.fileBacking(a) != nil {
				t.Fatal("old address retains backing")
			}
			if ret := sysMadvise(c, [6]uint64{d, 16384, 4}); ret != 0 {
				t.Fatal(ret)
			}
			clear(want)
			copy(want, obj.data[4096:])
			got, err = b.MemRead(d, 16384)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("DONTNEED refill differs: %v", err)
			}
			if f.pos != 23 || obj.data[4096] != 2 {
				t.Fatal("private bytes or remap changed file")
			}
			// The merged range is eligible for another complete-region remap.
			if ret := sysMremap(c, [6]uint64{d, 16384, 4096}); ret != dst {
				t.Fatal(ret)
			}
			if len(c.fileMappings) != 1 || c.fileBacking(d+4096) != nil {
				t.Fatal(c.fileMappings)
			}
		})
	}
}

type fileRemapFaultBackend struct {
	*testBackend
	source                                          uint64
	mapFail, readFail, sourceUnmapFail, cleanupFail bool
	writeAt                                         uint64
	failAnyWrite                                    bool
}

func (b *fileRemapFaultBackend) MemMap(a, n uint64, p int) error {
	if b.mapFail {
		return errors.New("map fault")
	}
	return b.testBackend.MemMap(a, n, p)
}
func (b *fileRemapFaultBackend) MemRead(a, n uint64) ([]byte, error) {
	if b.readFail && a == b.source {
		return nil, errors.New("read fault")
	}
	return b.testBackend.MemRead(a, n)
}
func (b *fileRemapFaultBackend) MemWrite(a uint64, p []byte) error {
	if b.failAnyWrite || (b.writeAt != 0 && a == b.writeAt) {
		return errors.New("write fault")
	}
	return b.testBackend.MemWrite(a, p)
}
func (b *fileRemapFaultBackend) MemUnmap(a, n uint64) error {
	if (a == b.source && b.sourceUnmapFail) || (a != b.source && b.cleanupFail) {
		return errors.New("unmap fault")
	}
	return b.testBackend.MemUnmap(a, n)
}

func TestMremapPrivateFileFailureLedgers(t *testing.T) {
	for _, mode := range []string{"shrink", "grow-map", "grow-fill", "grow-cleanup", "move-map", "move-read", "move-write", "move-fill", "move-source-unmap", "move-cleanup"} {
		t.Run(mode, func(t *testing.T) {
			b := &fileRemapFaultBackend{testBackend: newTestBackend()}
			c := &Context{B: b, Mem: memory.NewSpace()}
			f := &openFile{path: "/kept", data: bytes.Repeat([]byte{0x71}, 16384), pos: 13}
			c.fdTable()[7] = f
			raw := sysMmap(c, [6]uint64{0, 8192, 3, mapPrivate, 7, 4096})
			if raw < 0 {
				t.Fatal(raw)
			}
			a := uint64(raw)
			b.source = a
			dirty := bytes.Repeat([]byte{0xbb}, 8192)
			if err := b.MemWrite(a, dirty); err != nil {
				t.Fatal(err)
			}
			move := len(mode) >= 4 && mode[:4] == "move"
			dst := a + 8192
			regions := 1
			if move {
				if err := c.Mem.Map(dst, 4096, 1, "blocker"); err != nil {
					t.Fatal(err)
				}
				dst += 4096
				regions++
			}
			want := int64(-EFAULT)
			size := uint64(12288)
			switch mode {
			case "shrink":
				size = 4096
				b.cleanupFail = true
				want = -12
			case "grow-map", "move-map":
				b.mapFail = true
				want = -12
			case "grow-fill", "move-fill":
				b.writeAt = dst
				if move {
					b.writeAt += 8192
				}
			case "move-read":
				b.readFail = true
			case "move-write":
				b.failAnyWrite = true
			case "move-source-unmap":
				b.sourceUnmapFail = true
				want = -12
			case "grow-cleanup", "move-cleanup":
				b.failAnyWrite = true
				b.cleanupFail = true
				regions++
			}
			if ret := sysMremap(c, [6]uint64{a, 8192, size, 1}); ret != want {
				t.Fatalf("got %d want %d", ret, want)
			}
			b.readFail, b.failAnyWrite, b.cleanupFail, b.sourceUnmapFail = false, false, false, false
			b.writeAt = 0
			got, err := b.MemRead(a, 8192)
			if err != nil || !bytes.Equal(got, dirty) {
				t.Fatal("source bytes changed", err)
			}
			if r, ok := c.Mem.Find(a); !ok || r.Size != 8192 {
				t.Fatal("source ledger changed", r, ok)
			}
			if m := c.fileBacking(a); m == nil || m.end != a+8192 || m.offset != 4096 || m.file != f {
				t.Fatal("source backing changed", m)
			}
			if len(c.Mem.Regions()) != regions {
				t.Fatal(c.Mem.Regions())
			}
			retained := mode == "grow-cleanup" || mode == "move-cleanup"
			expectedBackings := 1
			if retained {
				expectedBackings++
				off := uint64(4096)
				n := uint64(12288)
				if !move {
					off += 8192
					n = 4096
				}
				if m := c.fileBacking(dst); m == nil || m.file != f || m.offset != off || m.end != dst+n {
					t.Fatal("cleanup lost metadata", m)
				}
				if ret := sysMadvise(c, [6]uint64{dst, n, 4}); ret != 0 {
					t.Fatal(ret)
				}
				got, err := b.MemRead(dst, n)
				if err != nil || !bytes.Equal(got, f.data[off:off+n]) {
					t.Fatal("retained range cannot refill", err)
				}
				if ret := sysMunmap(c, [6]uint64{dst, n}); ret != 0 {
					t.Fatal(ret)
				}
				expectedBackings--
			} else if c.fileBacking(dst) != nil && mode != "shrink" {
				t.Fatal("rollback retained destination metadata")
			}
			if len(c.fileMappings) != expectedBackings || f.pos != 13 {
				t.Fatal(c.fileMappings, f.pos)
			}
		})
	}
}

func TestMremapPrivateFilePreflight(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{path: "/high"}
	off := ^uint64(4095) - 4096
	raw := sysMmap(c, [6]uint64{0, 4096, 3, mapPrivate, 7, off})
	if raw < 0 {
		t.Fatal(raw)
	}
	a := uint64(raw)
	for _, tc := range []struct {
		flags uint64
		want  int64
	}{{0, -75}, {1, -75}, {3, -ENOSYS}, {4, -ENOSYS}, {5, -ENOSYS}} {
		if ret := sysMremap(c, [6]uint64{a, 4096, 8192, tc.flags, a + 16384}); ret != tc.want {
			t.Fatal(tc, ret)
		}
	}
	if len(b.maps) != 1 || len(b.unmaps) != 0 || len(c.fileMappings) != 1 {
		t.Fatal("preflight mutated mapping")
	}
	if _, offset, ok := c.FileMappingAt(a); !ok || offset != off {
		t.Fatal(offset, ok)
	}
}
