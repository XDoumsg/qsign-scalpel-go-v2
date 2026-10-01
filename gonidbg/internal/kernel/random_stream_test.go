package kernel

import (
	"bytes"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/randomsource"
	"io"
	"testing"
)

type streamBackend struct {
	emu.Backend
	data []byte
}

func (b *streamBackend) MemWrite(_ uint64, p []byte) error { b.data = append(b.data, p...); return nil }
func TestRandomSharedAdvancingStream(t *testing.T) {
	b := &streamBackend{}
	c := &Context{B: b, RandomSource: randomsource.New("seed")}
	if n := sysGetrandomChecked(c, [6]uint64{0x1001, 17}); n != 17 {
		t.Fatal(n)
	}
	for _, path := range []string{"/dev/random", "/dev/urandom"} {
		if n, ok := readRandomDevice(c, &openFile{path: path, chardev: true}, 0x3fff, 31); !ok || n != 31 {
			t.Fatalf("%d %v", n, ok)
		}
	}
	if n := sysGetrandomChecked(c, [6]uint64{0x1001, 19}); n != 19 {
		t.Fatal(n)
	}
	want := make([]byte, 98)
	io.ReadFull(randomsource.New("seed"), want)
	if !bytes.Equal(b.data, want) {
		t.Fatal("entrypoints do not share one address-independent stream")
	}
}
func TestRandomSourceErrorsReachGuest(t *testing.T) {
	c := &Context{B: &streamBackend{}, RandomSource: bytes.NewReader(nil)}
	if n := sysGetrandomChecked(c, [6]uint64{0x1000, 1}); n != -5 {
		t.Fatal(n)
	}
	if n, _ := readRandomDevice(c, &openFile{path: "/dev/random", chardev: true}, 0x1000, 1); n != -5 {
		t.Fatal(n)
	}
}
