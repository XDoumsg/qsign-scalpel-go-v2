package kernel

import (
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

// aliasTestBackend is a testBackend that also implements the shared-mapping
// interfaces, with aliasing modeled as one byte slice per shared buffer so the
// sharing and write-back behaviour can be asserted in plain Go.
type aliasTestBackend struct {
	*testBackend
	bufs []*aliasTestBuffer
	// aliased records (guest addr -> buffer, offset) so reads and writes resolve
	// through the shared buffer exactly as a real aliasing backend would.
	aliased map[uint64]aliasRef
}

type aliasRef struct {
	buf *aliasTestBuffer
	off uint64
}

type aliasTestBuffer struct {
	data []byte
}

func (b *aliasTestBuffer) Cap() uint64 { return uint64(len(b.data)) }
func (b *aliasTestBuffer) Read(off uint64, p []byte) error {
	copy(p, b.data[off:])
	return nil
}
func (b *aliasTestBuffer) Write(off uint64, p []byte) error {
	copy(b.data[off:], p)
	return nil
}

func newAliasTestBackend() *aliasTestBackend {
	return &aliasTestBackend{testBackend: newTestBackend(), aliased: map[uint64]aliasRef{}}
}

func (b *aliasTestBackend) NewSharedBuffer(size uint64) (emu.SharedBuffer, error) {
	buf := &aliasTestBuffer{data: make([]byte, size)}
	b.bufs = append(b.bufs, buf)
	return buf, nil
}

func (b *aliasTestBackend) MemMapAlias(addr uint64, buf emu.SharedBuffer, bufOff, size uint64, prot int) error {
	tb, ok := buf.(*aliasTestBuffer)
	if !ok {
		return errors.New("not an alias test buffer")
	}
	_ = prot
	b.aliased[addr] = aliasRef{buf: tb, off: bufOff}
	return nil
}

// Read/write go through the shared buffer when the address is aliased, which is
// what makes a test able to observe real sharing through the guest interface.
func (b *aliasTestBackend) MemWrite(addr uint64, data []byte) error {
	if ref, ok := b.aliased[addr]; ok {
		return ref.buf.Write(ref.off, data)
	}
	return b.testBackend.MemWrite(addr, data)
}

func (b *aliasTestBackend) MemRead(addr, size uint64) ([]byte, error) {
	if ref, ok := b.aliased[addr]; ok {
		out := make([]byte, size)
		if err := ref.buf.Read(ref.off, out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return b.testBackend.MemRead(addr, size)
}

func (b *aliasTestBackend) MemUnmap(addr, size uint64) error {
	delete(b.aliased, addr)
	return b.testBackend.MemUnmap(addr, size)
}

// MAP_SHARED must give two mappings of the same file region one set of bytes: a
// write through either has to be visible through the other. A private copy would
// pass an "initial contents" check but fail this.
func TestSharedMappingAliasesSameFileRegion(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("HELLO-SHARED-FILE")}

	first := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if first < 0 {
		t.Fatalf("first shared mmap: %d", first)
	}
	second := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if second < 0 {
		t.Fatalf("second shared mmap: %d", second)
	}
	a1, a2 := uint64(first), uint64(second)
	if a1 == a2 {
		t.Fatal("two shared mappings were given the same address")
	}
	if len(b.bufs) != 1 {
		t.Fatalf("expected one shared buffer for both mappings, got %d", len(b.bufs))
	}

	// Both mappings must start with the file's contents.
	for _, a := range []uint64{a1, a2} {
		got, err := b.MemRead(a, 10)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "HELLO-SHAR" {
			t.Fatalf("mapping 0x%x read %q, want %q", a, got, "HELLO-SHAR")
		}
	}

	// Write through the first mapping; the second must observe it.
	if err := b.MemWrite(a1, []byte("CHANGED!!!")); err != nil {
		t.Fatal(err)
	}
	got, err := b.MemRead(a2, 10)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "CHANGED!!!" {
		t.Fatalf("second mapping read %q, want %q (mappings are not shared)", got, "CHANGED!!!")
	}
}

// Unmapping the last shared mapping must write the modified bytes back to the
// file. Sharing that never reaches the file is not MAP_SHARED.
func TestSharedMappingWritesBackToFile(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	orig := []byte("0123456789ABCDEF")
	c.fdTable()[7] = &openFile{data: append([]byte(nil), orig...)}

	raw := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if raw < 0 {
		t.Fatal(raw)
	}
	a := uint64(raw)
	if err := b.MemWrite(a, []byte("WXYZ")); err != nil {
		t.Fatal(err)
	}
	if ret := sysMunmap(c, [6]uint64{a, 4096}); ret != 0 {
		t.Fatalf("munmap: %d", ret)
	}
	f := c.fdTable()[7]
	got := c.fileData(f)
	if string(got[:4]) != "WXYZ" {
		t.Fatalf("file begins %q, want %q: shared write was not written back", got[:4], "WXYZ")
	}
	// Bytes outside the written region must be preserved.
	if string(got[4:16]) != "456789ABCDEF" {
		t.Fatalf("file middle %q, want %q", got[4:16], "456789ABCDEF")
	}
}

// A shared mapping must still be shared while one of its mappings is unmapped:
// flushing when the first mapping goes away would detach the survivor.
func TestSharedMappingSurvivesPartialUnmap(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("SHARED")}

	r1 := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	r2 := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if r1 < 0 || r2 < 0 {
		t.Fatalf("mmap: %d %d", r1, r2)
	}
	a1, a2 := uint64(r1), uint64(r2)
	if ret := sysMunmap(c, [6]uint64{a1, 4096}); ret != 0 {
		t.Fatal(ret)
	}
	if err := b.MemWrite(a2, []byte("STILL")); err != nil {
		t.Fatal(err)
	}
	got, err := b.MemRead(a2, 5)
	if err != nil || string(got) != "STILL" {
		t.Fatalf("%q %v", got, err)
	}
	// The flush must not have happened yet.
	if string(c.fileData(c.fdTable()[7])[:5]) == "STILL" {
		t.Fatal("flush happened while a mapping was still live")
	}
}

// A backend without aliasing support must refuse MAP_SHARED rather than quietly
// handing back private memory that pretends to be shared.
func TestSharedMappingRefusedWithoutAliasSupport(t *testing.T) {
	c := &Context{B: newTestBackend(), Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("DATA")}
	if ret := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7}); ret != -EINVAL {
		t.Fatalf("MAP_SHARED without alias support returned %d, want -EINVAL", ret)
	}
	if regions := c.Mem.Regions(); len(regions) != 0 {
		t.Fatalf("refused mapping left address space entries: %v", regions)
	}
}

// MAP_SHARED_VALIDATE sets both sharing bits; it must be treated as shared, not
// rejected as invalid.
func TestSharedValidateIsTreatedAsShared(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("VALIDATE")}
	r1 := sysMmap(c, [6]uint64{0, 4096, 3, mapSharedValidate, 7})
	r2 := sysMmap(c, [6]uint64{0, 4096, 3, mapSharedValidate, 7})
	if r1 < 0 || r2 < 0 {
		t.Fatalf("MAP_SHARED_VALIDATE: %d %d", r1, r2)
	}
	if err := b.MemWrite(uint64(r1), []byte("SEEN")); err != nil {
		t.Fatal(err)
	}
	got, err := b.MemRead(uint64(r2), 4)
	if err != nil || string(got) != "SEEN" {
		t.Fatalf("%q %v: MAP_SHARED_VALIDATE is not shared", got, err)
	}
}

// An invalid sharing combination (neither MAP_PRIVATE nor MAP_SHARED) is still
// rejected.
func TestInvalidSharingFlagsRejected(t *testing.T) {
	c := &Context{B: newAliasTestBackend(), Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("DATA")}
	if ret := sysMmap(c, [6]uint64{0, 4096, 3, 0, 7}); ret != -EINVAL {
		t.Fatalf("flags without a sharing mode returned %d, want -EINVAL", ret)
	}
}

// msync must flush shared writes to the file before the mapping is unmapped.
func TestMsyncFlushesSharedWriteback(t *testing.T) {
	b := newAliasTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("0123456789")}
	raw := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if raw < 0 {
		t.Fatal(raw)
	}
	a := uint64(raw)
	if err := b.MemWrite(a, []byte("SYNC")); err != nil {
		t.Fatal(err)
	}
	// Not yet flushed: the mapping is still live and nothing asked for a flush.
	if string(c.fileData(c.fdTable()[7])[:4]) == "SYNC" {
		t.Fatal("write reached the file before msync")
	}
	if ret := sysMsync(c, [6]uint64{a, 4096, 4}); ret != 0 {
		t.Fatalf("msync: %d", ret)
	}
	if got := string(c.fileData(c.fdTable()[7])[:4]); got != "SYNC" {
		t.Fatalf("file after msync = %q, want %q", got, "SYNC")
	}
	// The mapping stays usable after a flush.
	if err := b.MemWrite(a, []byte("MORE")); err != nil {
		t.Fatal(err)
	}
	if ret := sysMsync(c, [6]uint64{a, 4096, 1}); ret != 0 {
		t.Fatalf("async msync: %d", ret)
	}
	if got := string(c.fileData(c.fdTable()[7])[:4]); got != "MORE" {
		t.Fatalf("file after second msync = %q, want %q", got, "MORE")
	}
}

// MS_INVALIDATE would discard live guest writes in this model, so it is refused
// rather than silently accepted.
func TestMsyncInvalidateIsRefused(t *testing.T) {
	c := &Context{B: newAliasTestBackend(), Mem: memory.NewSpace()}
	c.fdTable()[7] = &openFile{data: []byte("DATA")}
	raw := sysMmap(c, [6]uint64{0, 4096, 3, mapShared, 7})
	if raw < 0 {
		t.Fatal(raw)
	}
	if ret := sysMsync(c, [6]uint64{uint64(raw), 4096, 2}); ret != -EINVAL {
		t.Fatalf("MS_INVALIDATE returned %d, want -EINVAL", ret)
	}
}
