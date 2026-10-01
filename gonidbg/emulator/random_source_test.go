package emulator

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/sisi0318/gonidbg/internal/kernel"
	"github.com/sisi0318/gonidbg/internal/randomsource"
)

func TestRandomSourceSharedAcrossAuxvAndSyscalls(t *testing.T) {
	b := &auxvRandomBackend{data: map[uint64][]byte{}}
	e := newRandomEmulator(b)
	e.cfg.RandomSeed = "shared-seed"
	if err := registerHostFns(e); err != nil {
		t.Fatal(err)
	}
	c := &kernel.Context{B: b, RandomSource: e.randomSource()}
	expected := make([]byte, 48)
	io.ReadFull(randomsource.New("shared-seed"), expected)
	if !bytes.Equal(b.data[e.atRandom], expected[:16]) {
		t.Fatal("auxv did not consume first stream bytes")
	}
	tail := make([]byte, 32)
	if _, err := io.ReadFull(c.RandomSource, tail); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tail, expected[16:]) {
		t.Fatal("kernel source did not follow auxv")
	}
}

type failedRandomReader struct{ err error }

func (r failedRandomReader) Read([]byte) (int, error) { return 0, r.err }
func TestAuxvEntropyFailure(t *testing.T) {
	b := &auxvRandomBackend{data: map[uint64][]byte{}}
	e := newRandomEmulator(b)
	want := errors.New("entropy unavailable")
	e.random = failedRandomReader{want}
	if err := registerHostFns(e); !errors.Is(err, want) {
		t.Fatalf("error=%v", err)
	}
	if len(b.data) != 0 || e.atRandom != 0 {
		t.Fatal("auxv published on entropy failure")
	}
}
