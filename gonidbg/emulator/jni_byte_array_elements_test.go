package emulator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

type byteElementsBackend struct {
	emu.Backend
	regs                                               map[emu.Reg]uint64
	regions                                            map[uint64][]byte
	reads                                              int
	failMap, failWrite, failRead, shortRead, failUnmap bool
}

func (b *byteElementsBackend) RegRead(r emu.Reg) (uint64, error)  { return b.regs[r], nil }
func (b *byteElementsBackend) RegWrite(r emu.Reg, v uint64) error { b.regs[r] = v; return nil }
func (b *byteElementsBackend) MemMap(a, n uint64, p int) error {
	if b.failMap {
		return errors.New("map failure")
	}
	b.regions[a] = make([]byte, n)
	return nil
}
func (b *byteElementsBackend) MemUnmap(a, n uint64) error {
	if b.failUnmap {
		return errors.New("unmap failure")
	}
	delete(b.regions, a)
	return nil
}
func (b *byteElementsBackend) MemWrite(a uint64, d []byte) error {
	if b.failWrite {
		return errors.New("write failure")
	}
	for base, r := range b.regions {
		if a >= base && a-base <= uint64(len(r)) && uint64(len(d)) <= uint64(len(r))-(a-base) {
			copy(r[a-base:], d)
			return nil
		}
	}
	return errors.New("unmapped write")
}
func (b *byteElementsBackend) MemRead(a, n uint64) ([]byte, error) {
	b.reads++
	if b.failRead {
		return nil, errors.New("read failure")
	}
	for base, r := range b.regions {
		if a >= base && a-base <= uint64(len(r)) && n <= uint64(len(r))-(a-base) {
			if b.shortRead && n > 0 {
				n--
			}
			return append([]byte(nil), r[a-base:a-base+n]...), nil
		}
	}
	return nil, errors.New("unmapped read")
}
func byteElementsDispatcher() (*Emulator, *byteElementsBackend, func(int, ...uint64) uint64) {
	b := &byteElementsBackend{regs: make(map[emu.Reg]uint64), regions: map[uint64][]byte{128: make([]byte, 16)}}
	e := &Emulator{be: b, vm: dvm.NewVM(), mem: memory.NewSpace()}
	_ = e.mem.Map(0, 4096, ProtRead|ProtWrite, "isCopy fixture")
	return e, b, func(slot int, args ...uint64) uint64 {
		for i := 0; i < 4; i++ {
			b.regs[emu.Reg(int(emu.RegX1)+i)] = 0
		}
		for i, a := range args {
			b.regs[emu.Reg(int(emu.RegX1)+i)] = a
		}
		e.handleJNI(slot, b)
		return b.regs[emu.RegX0]
	}
}
func TestJNIByteArrayElementsLifecycle(t *testing.T) {
	for _, finish := range []uint64{0, 2, 0xdeadbeef00000002} {
		t.Run(string(rune('a'+finish%3)), func(t *testing.T) {
			e, b, call := byteElementsDispatcher()
			data := []byte{1, 2, 3}
			ref := uint64(dvm.NewByteArray(e.vm, data))
			p := call(jniGetByteArrayElements, ref, 128)
			pin := e.arrayPins[p]
			if p == 0 || !bytes.Equal(b.regions[p][:3], data) || b.regions[128][0] != 1 {
				t.Fatal("missing copy or isCopy")
			}
			alias := call(jniNewGlobalRef, ref)
			call(jniDeleteLocalRef, ref)
			copy(b.regions[p], []byte{4, 5, 6})
			call(jniRelByteArrayElements, alias, p, 0xbeef00000001)
			if !bytes.Equal(data, []byte{4, 5, 6}) || e.arrayPins[p] != pin || b.regions[p] == nil {
				t.Fatal("COMMIT lost pin or copy")
			}
			copy(b.regions[p], []byte{7, 8, 9})
			call(jniRelByteArrayElements, alias, p, 1)
			if !bytes.Equal(data, []byte{7, 8, 9}) {
				t.Fatal("repeated COMMIT failed")
			}
			copy(b.regions[p], []byte{10, 11, 12})
			reads := b.reads
			call(jniRelByteArrayElements, alias, p, finish)
			want := []byte{7, 8, 9}
			if int32(finish) == 0 {
				want = []byte{10, 11, 12}
			} else if b.reads != reads {
				t.Fatal("ABORT read memory")
			}
			if !bytes.Equal(data, want) || len(e.arrayPins) != 0 || b.regions[p] != nil || e.vm.Deref(pin) != nil || e.vm.Deref(dvm.Ref(alias)) == nil {
				t.Fatal("incorrect final release")
			}
			reads = b.reads
			call(jniRelByteArrayElements, alias, p, 0)
			if b.reads != reads {
				t.Fatal("double release read memory")
			}
		})
	}
}
func TestJNIByteArrayElementsRejectMismatches(t *testing.T) {
	e, b, call := byteElementsDispatcher()
	data := []byte{1, 2}
	ref := uint64(dvm.NewByteArray(e.vm, data))
	other := uint64(dvm.NewByteArray(e.vm, []byte{1, 2}))
	p := call(jniGetByteArrayElements, ref)
	q := call(jniGetByteArrayElements, other)
	for _, args := range [][]uint64{{other, p, 0}, {other, p, 2}, {ref, q, 0}, {ref, p + 1, 0}, {ref, 0, 0}, {0, p, 0}, {ref, p, 3}, {ref, p, ^uint64(0)}} {
		call(jniRelByteArrayElements, args...)
	}
	if b.reads != 0 || len(e.arrayPins) != 2 || !bytes.Equal(data, []byte{1, 2}) {
		t.Fatal("invalid release mutated pins or arrays")
	}
	call(jniRelByteArrayElements, ref, p, 2)
	call(jniRelByteArrayElements, other, q, 2)
}
func TestJNIByteArrayElementsIndependentAndEmptyPins(t *testing.T) {
	for _, data := range [][]byte{nil, {1, 2}} {
		e, b, call := byteElementsDispatcher()
		ref := uint64(dvm.NewByteArray(e.vm, data))
		p := call(jniGetByteArrayElements, ref)
		q := call(jniGetByteArrayElements, ref)
		if p == 0 || q == 0 || p == q || len(e.arrayPins) != 2 {
			t.Fatal("pins not independent")
		}
		call(jniRelByteArrayElements, ref, p, 2)
		if len(e.arrayPins) != 1 || b.regions[q] == nil {
			t.Fatal("release damaged other pin")
		}
		call(jniRelByteArrayElements, ref, q, 0)
		if len(e.arrayPins) != 0 || (len(data) == 0 && b.reads != 0) {
			t.Fatal("empty/final release failed")
		}
	}
}
func TestJNIByteArrayElementsAcquisitionErrors(t *testing.T) {
	for _, kind := range []string{"null", "wrong type", "map", "write", "isCopy"} {
		t.Run(kind, func(t *testing.T) {
			e, b, call := byteElementsDispatcher()
			ref := uint64(dvm.NewByteArray(e.vm, []byte{1, 2}))
			cp := uint64(128)
			switch kind {
			case "null":
				ref = 0
			case "wrong type":
				ref = uint64(dvm.NewString(e.vm, "text"))
			case "map":
				b.failMap = true
			case "write":
				b.failWrite = true
			case "isCopy":
				cp = 64
			}
			if call(jniGetByteArrayElements, ref, cp) != 0 || !e.vm.ExceptionCheck() || len(e.arrayPins) != 0 || len(b.regions) != 1 || len(e.mem.Regions()) != 1 {
				t.Fatal("failed acquisition leaked pin/mapping or returned success")
			}
		})
	}
}
func TestJNIByteArrayElementsReleaseErrors(t *testing.T) {
	for _, kind := range []string{"read", "short", "unmap"} {
		t.Run(kind, func(t *testing.T) {
			e, b, call := byteElementsDispatcher()
			data := []byte{1, 2}
			ref := uint64(dvm.NewByteArray(e.vm, data))
			p := call(jniGetByteArrayElements, ref)
			copy(b.regions[p], []byte{3, 4})
			b.failRead = kind == "read"
			b.shortRead = kind == "short"
			b.failUnmap = kind == "unmap"
			call(jniRelByteArrayElements, ref, p, 0)
			if !e.vm.ExceptionCheck() || len(e.arrayPins) != 1 {
				t.Fatal("error lost pin or exception")
			}
			if kind != "unmap" && !bytes.Equal(data, []byte{1, 2}) {
				t.Fatal("failed read partially mutated array")
			}
			b.failUnmap = false
			e.vm.ExceptionClear()
			reads := b.reads
			call(jniRelByteArrayElements, ref, p, 2)
			if len(e.arrayPins) != 0 || b.reads != reads || e.vm.ExceptionCheck() {
				t.Fatal("ABORT could not clean up failed release")
			}
		})
	}
}
