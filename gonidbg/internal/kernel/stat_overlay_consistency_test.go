package kernel

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"

	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

// Path-based metadata must describe the same overlay used by fstat and mmap,
// including an empty overlay (which must not fall back to the original asset).
func TestMappedFileStatOverlayConsistency(t *testing.T) {
	for _, size := range []int{0, 513, 8193} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			b := newTestBackend()
			fs := vfs.New("", 1, 1, "test")
			const path = "/data/local/stat-overlay.bin"
			fs.SetFallback(func(p string) ([]byte, bool, error) {
				return []byte("original asset"), p == path, nil
			})
			c := &Context{B: b, Mem: memory.NewSpace(), VFS: fs}
			c.Mem.Map(0x10000, 12288, 3, "write-buffer")
			writeCString(t, b, 0x1000, path)
			fd := sysOpenat(c, [6]uint64{^uint64(99), 0x1000, oRDWR | oTRUNC})
			if fd < 0 {
				t.Fatalf("openat = %d", fd)
			}
			data := bytes.Repeat([]byte{0x5a}, size)
			if err := b.MemWrite(0x10000, data); err != nil {
				t.Fatal(err)
			}
			if got := sysWrite(c, [6]uint64{uint64(fd), 0x10000, uint64(size)}); got != int64(size) {
				t.Fatalf("write = %d", got)
			}
			if size > 0 {
				addr := sysMmap(c, [6]uint64{0, uint64(size), 1, mapPrivate, uint64(fd)})
				if addr < 0 {
					t.Fatalf("mmap = %d", addr)
				}
				got, err := b.MemRead(uint64(addr), uint64(size))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("mapping does not contain overlay: %v", err)
				}
				if name, offset, ok := c.FileMappingAt(uint64(addr)); !ok || name != path || offset != 0 {
					t.Fatalf("mapping identity = %q, %d, %v", name, offset, ok)
				}
			}
			for _, query := range []struct {
				name                     string
				call                     func() int64
				sizeOffset, blocksOffset uint64
			}{
				{"fstat", func() int64 { return sysFstat(c, [6]uint64{uint64(fd), 0x4000}) }, 48, 64},
				{"newfstatat", func() int64 { return sysNewfstatat(c, [6]uint64{^uint64(99), 0x1000, 0x4000}) }, 48, 64},
				{"statx", func() int64 { return sysStatx(c, [6]uint64{^uint64(99), 0x1000, 0, 0x7ff, 0x4000}) }, 40, 48},
			} {
				if got := query.call(); got != 0 {
					t.Fatalf("%s = %d", query.name, got)
				}
				st, _ := b.MemRead(0x4000, 128)
				gotSize := binary.LittleEndian.Uint64(st[query.sizeOffset:])
				gotBlocks := binary.LittleEndian.Uint64(st[query.blocksOffset:])
				if gotSize != uint64(size) || gotBlocks != uint64((size+511)/512) {
					t.Errorf("%s size/blocks = %d/%d, want %d/%d", query.name, gotSize, gotBlocks, size, (size+511)/512)
				}
			}
		})
	}
}
