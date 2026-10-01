package kernel

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

type randomTestBackend struct {
	emu.Backend
	writes int
	failAt int
	sizes  []int
}

func (b *randomTestBackend) MemWrite(_ uint64, data []byte) error {
	b.writes++
	if b.writes == b.failAt {
		return errors.New("write fault")
	}
	b.sizes = append(b.sizes, len(data))
	return nil
}
func TestRandomBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name        string
		addr, count uint64
		failAt      int
		want        int64
		source      []byte
	}{
		{"zero", 0, 0, 0, 0, nil},
		{"null", 0, 1, 0, -EFAULT, nil},
		{"wrap", ^uint64(0) - 1, 3, 0, -EFAULT, nil},
		{"huge fault", 4096, ^uint64(0), 1, -EFAULT, make([]byte, 4096)},
		{"unaligned", 4095, 3, 0, 3, []byte{1, 2, 3}},
		{"partial fault", 4095, 3, 2, 1, []byte{1, 2, 3}},
		{"entropy failure", 4096, 3, 0, -5, []byte{1}},
		{"partial entropy failure", 4095, 3, 0, 1, []byte{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &randomTestBackend{failAt: tc.failAt}
			got := readRandomBytes(&Context{B: b}, tc.addr, tc.count, bytes.NewReader(tc.source))
			if got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
			for _, n := range b.sizes {
				if n > 4096 {
					t.Fatalf("unbounded write %d", n)
				}
			}
		})
	}
}
func TestRandomFlagsAndPermissions(t *testing.T) {
	c := &Context{B: &randomTestBackend{}, Mem: memory.NewSpace()}
	for _, flags := range []uint64{8, grndRandom | grndInsecure} {
		if got := sysGetrandomChecked(c, [6]uint64{0, 0, flags}); got != -EINVAL {
			t.Fatalf("flags %d: %d", flags, got)
		}
	}
	for _, flags := range []uint64{0, 1, 2, 3, 4, 5, 1 << 32} {
		if got := sysGetrandomChecked(c, [6]uint64{0, 0, flags}); got != 0 {
			t.Fatalf("flags %d: %d", flags, got)
		}
	}
	if err := c.Mem.Map(4096, 4096, emu.ProtRead, "readonly"); err != nil {
		t.Fatal(err)
	}
	if got := readRandomBytes(c, 4096, 1, bytes.NewReader([]byte{1})); got != -EFAULT {
		t.Fatal(got)
	}
}
func TestRandomDeviceRecognition(t *testing.T) {
	c := &Context{B: &randomTestBackend{}}
	for _, path := range []string{"/dev/random", "/dev/urandom"} {
		if n, ok := readRandomDevice(c, &openFile{path: path, chardev: true}, 0, 0); !ok || n != 0 {
			t.Fatalf("%s: %d %v", path, n, ok)
		}
	}
	if _, ok := readRandomDevice(c, &openFile{path: "/dev/urandom"}, 0, 0); ok {
		t.Fatal("regular file intercepted")
	}
}
