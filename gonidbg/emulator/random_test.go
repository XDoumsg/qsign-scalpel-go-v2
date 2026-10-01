package emulator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

type auxvRandomBackend struct {
	emu.Backend
	mapFail, unmapFail bool
	writeFail          uint64
	data               map[uint64][]byte
}

func (b *auxvRandomBackend) MemMap(uint64, uint64, int) error {
	if b.mapFail {
		return errors.New("map fault")
	}
	return nil
}
func (b *auxvRandomBackend) MemUnmap(uint64, uint64) error {
	if b.unmapFail {
		return errors.New("unmap fault")
	}
	return nil
}
func (b *auxvRandomBackend) MemWrite(addr uint64, data []byte) error {
	if addr == b.writeFail {
		return errors.New("write fault")
	}
	b.data[addr] = append([]byte(nil), data...)
	return nil
}
func newRandomEmulator(b *auxvRandomBackend) *Emulator {
	return &Emulator{be: b, mem: memory.NewSpace(), fs: vfs.New("", 1, 0, "test"), hostByName: map[string]hostFn{}}
}
func TestAuxvRandomPayload(t *testing.T) {
	t.Setenv("GONIDBG_AUXV_TRACE", "")
	var previous []byte
	for i := 0; i < 2; i++ {
		b := &auxvRandomBackend{data: map[uint64][]byte{}}
		e := newRandomEmulator(b)
		if err := registerHostFns(e); err != nil {
			t.Fatal(err)
		}
		if e.atRandom != 0x7fc15207d8 || e.auxv[atRANDOM] != e.atRandom {
			t.Fatalf("VA changed: %#x", e.atRandom)
		}
		payload := b.data[e.atRandom]
		if len(payload) != 16 {
			t.Fatalf("random size %d", len(payload))
		}
		if previous != nil && bytes.Equal(previous, payload) {
			t.Fatal("repeated random payload")
		}
		previous = payload
	}
}
func TestAuxvInitializationFailures(t *testing.T) {
	for _, tc := range []struct {
		name               string
		mapFail, unmapFail bool
		writeFail          uint64
		retain             bool
	}{
		{"map", true, false, 0, false},
		{"random", false, false, 0x7fc15207d8, false},
		{"platform", false, false, 0x7fc15207f8, false},
		{"execfn", false, false, 0x7fc1521fe9, false},
		{"cleanup", false, true, 0x7fc15207d8, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &auxvRandomBackend{mapFail: tc.mapFail, unmapFail: tc.unmapFail, writeFail: tc.writeFail, data: map[uint64][]byte{}}
			e := newRandomEmulator(b)
			if err := registerHostFns(e); err == nil {
				t.Fatal("failure ignored")
			}
			if e.atRandom != 0 || e.auxv != nil {
				t.Fatal("published incomplete auxv")
			}
			if _, ok := e.mem.Find(0x7fc1520000); ok != tc.retain {
				t.Fatal("incorrect rollback ledger")
			}
		})
	}
}
