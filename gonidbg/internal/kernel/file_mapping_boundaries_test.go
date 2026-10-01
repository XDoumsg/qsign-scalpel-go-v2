package kernel

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestFileMmapOffsetOverflowPreservesFixedMapping(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{path: "/original", data: []byte("kept"), pos: 3}
	const addr = 0x10000
	if got := sysMmap(c, [6]uint64{addr, 8192, 3, mapPrivate | mapFixed, 7}); got != addr {
		t.Fatal(got)
	}
	maps, unmaps := len(b.maps), len(b.unmaps)
	for _, length := range []uint64{1, 4096, 4097, 8192} {
		if got := sysMmap(c, [6]uint64{addr, length, 3, mapPrivate | mapFixed, 7, ^uint64(4095)}); got != -75 {
			t.Fatalf("length=%d: got %d, want EOVERFLOW", length, got)
		}
	}
	if len(b.maps) != maps || len(b.unmaps) != unmaps {
		t.Fatal("overflow reached backend mapping operations")
	}
	got, err := b.MemRead(addr, 4)
	if err != nil || string(got) != "kept" {
		t.Fatalf("original bytes=%q err=%v", got, err)
	}
	if r, ok := c.Mem.Find(addr); !ok || r.Size != 8192 {
		t.Fatalf("original region=%+v present=%v", r, ok)
	}
	if path, off, ok := c.FileMappingAt(addr + 4096); !ok || path != "/original" || off != 4096 {
		t.Fatalf("original backing=%q %x %v", path, off, ok)
	}
	if c.fdTable()[7].pos != 3 {
		t.Fatal("overflow changed descriptor position")
	}
}

func TestFileMmapHighOffsetSplitDoesNotWrap(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{path: "/high", data: []byte("must not reload")}
	const offset = ^uint64(4095) - 8192
	raw := sysMmap(c, [6]uint64{0, 8192, 3, mapPrivate, 7, offset})
	if raw < 0 {
		t.Fatal(raw)
	}
	addr := uint64(raw)
	if ret := sysMunmap(c, [6]uint64{addr, 4096}); ret != 0 {
		t.Fatal(ret)
	}
	if _, off, ok := c.FileMappingAt(addr + 4096); !ok || off != offset+4096 {
		t.Fatalf("tail offset=%x present=%v", off, ok)
	}
	if err := b.MemWrite(addr+4096, []byte("dirty")); err != nil {
		t.Fatal(err)
	}
	if ret := sysMadvise(c, [6]uint64{addr + 4096, 4096, 4}); ret != 0 {
		t.Fatal(ret)
	}
	got, err := b.MemRead(addr+4096, 4096)
	if err != nil || !bytes.Equal(got, make([]byte, 4096)) {
		t.Fatalf("high-offset EOF page not zero: err=%v", err)
	}
}

func TestFileDontneedEOFTailAndWholePages(t *testing.T) {
	for _, size := range []int{0, 4096, 4099} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			b := newTestBackend()
			c := &Context{B: b, Mem: memory.NewSpace()}
			data := bytes.Repeat([]byte{0x71}, size)
			f := &openFile{data: data, pos: 17}
			c.fdTable()[7] = f
			raw := sysMmap(c, [6]uint64{0, 8192, 3, mapPrivate, 7, 4096})
			if raw < 0 {
				t.Fatal(raw)
			}
			addr := uint64(raw)
			want := make([]byte, 8192)
			if size > 4096 {
				copy(want, data[4096:])
			}
			got, err := b.MemRead(addr, 8192)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("initial EOF contents differ: %v", err)
			}
			if err := b.MemWrite(addr, bytes.Repeat([]byte{0xcc}, 8192)); err != nil {
				t.Fatal(err)
			}
			if ret := sysMadvise(c, [6]uint64{addr, 8192, 4}); ret != 0 {
				t.Fatal(ret)
			}
			got, err = b.MemRead(addr, 8192)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("restored EOF contents differ: %v", err)
			}
			if f.pos != 17 || !bytes.Equal(f.data, data) {
				t.Fatal("private mapping changed file contents or position")
			}
		})
	}
}

type dontneedFailureBackend struct {
	*testBackend
	failAt    uint64
	flushes   int
	failFlush bool
}

func (b *dontneedFailureBackend) MemWrite(addr uint64, data []byte) error {
	if addr == b.failAt {
		return errors.New("injected write failure")
	}
	return b.testBackend.MemWrite(addr, data)
}

func (b *dontneedFailureBackend) FlushCache() error {
	b.flushes++
	if b.failFlush {
		return errors.New("injected cache failure")
	}
	return nil
}

func TestDontneedWriteFailureFlushesChangedPages(t *testing.T) {
	b := &dontneedFailureBackend{testBackend: newTestBackend()}
	c := &Context{B: b, Mem: memory.NewSpace()}
	raw := sysMmap(c, [6]uint64{0, 8192, 3, mapPrivate | 0x20})
	if raw < 0 {
		t.Fatal(raw)
	}
	addr := uint64(raw)
	if err := b.MemWrite(addr, bytes.Repeat([]byte{0x42}, 8192)); err != nil {
		t.Fatal(err)
	}
	b.failAt = addr + 4096
	if ret := sysMadvise(c, [6]uint64{addr, 8192, 4}); ret != -EFAULT {
		t.Fatal(ret)
	}
	want := append(make([]byte, 4096), bytes.Repeat([]byte{0x42}, 4096)...)
	got, err := b.MemRead(addr, 8192)
	if err != nil || !bytes.Equal(got, want) || b.flushes != 1 {
		t.Fatalf("partial failure state differs, flushes=%d err=%v", b.flushes, err)
	}
	b.failAt = 0
	b.failFlush = true
	if ret := sysMadvise(c, [6]uint64{addr, 8192, 4}); ret != -EFAULT {
		t.Fatal(ret)
	}
	got, err = b.MemRead(addr, 8192)
	if err != nil || !bytes.Equal(got, make([]byte, 8192)) || b.flushes != 2 {
		t.Fatalf("cache failure state differs, flushes=%d err=%v", b.flushes, err)
	}
}

func TestDontneedPreflightRejectsWithoutContentChanges(t *testing.T) {
	for _, hole := range []bool{false, true} {
		b := &dontneedFailureBackend{testBackend: newTestBackend()}
		c := &Context{B: b, Mem: memory.NewSpace()}
		if err := c.Mem.Map(0x1000, 4096, 3, "mmap-anonymous"); err != nil {
			t.Fatal(err)
		}
		wantRet := int64(-12)
		if !hole {
			if err := c.Mem.Map(0x2000, 4096, 3, "loader"); err != nil {
				t.Fatal(err)
			}
			wantRet = -EINVAL
		}
		if err := b.MemWrite(0x1000, []byte("kept")); err != nil {
			t.Fatal(err)
		}
		if ret := sysMadvise(c, [6]uint64{0x1000, 8192, 4}); ret != wantRet {
			t.Fatal(ret)
		}
		got, err := b.MemRead(0x1000, 4)
		if err != nil || string(got) != "kept" || b.flushes != 0 {
			t.Fatalf("preflight changed memory: %q flushes=%d err=%v", got, b.flushes, err)
		}
	}
}
