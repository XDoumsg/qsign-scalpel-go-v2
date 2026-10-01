package emulator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
)

type arrayRegionBackend struct {
	emu.Backend
	regs          map[emu.Reg]uint64
	memory        []byte
	reads, writes int
	fail, short   bool
}

func (b *arrayRegionBackend) RegRead(r emu.Reg) (uint64, error)  { return b.regs[r], nil }
func (b *arrayRegionBackend) RegWrite(r emu.Reg, v uint64) error { b.regs[r] = v; return nil }
func (b *arrayRegionBackend) MemRead(addr, size uint64) ([]byte, error) {
	b.reads++
	if b.fail {
		return nil, errors.New("unmapped memory")
	}
	if b.short {
		return nil, nil
	}
	return append([]byte(nil), b.memory[addr:addr+size]...), nil
}
func (b *arrayRegionBackend) MemWrite(addr uint64, data []byte) error {
	b.writes++
	if b.fail {
		return errors.New("unmapped memory")
	}
	copy(b.memory[addr:], data)
	return nil
}

func TestJNIByteArrayRegions(t *testing.T) {
	for _, slot := range []int{jniGetByteArrayRegion, jniSetByteArrayRegion} {
		t.Run(jniLabel(slot), func(t *testing.T) {
			for _, tc := range []struct {
				name            string
				start, length   uint64
				kind, exception string
				fail, short     bool
			}{
				{name: "full", length: 4},
				{name: "middle", start: 1, length: 2},
				{name: "last", start: 3, length: 1},
				{name: "empty start"},
				{name: "empty end", start: 4},
				{name: "empty array", kind: "empty"},
				{name: "upper register bits ignored", start: 0xdeadbeef00000001, length: 0xffffffff00000002},
				{name: "negative start zero extended", start: 0xffffffff, length: 1, exception: "ArrayIndexOutOfBoundsException"},
				{name: "negative start sign extended", start: ^uint64(0), length: 1, exception: "ArrayIndexOutOfBoundsException"},
				{name: "negative length zero extended", length: 0xffffffff, exception: "ArrayIndexOutOfBoundsException"},
				{name: "negative length sign extended", start: 1, length: ^uint64(0), exception: "ArrayIndexOutOfBoundsException"},
				{name: "signed sum overflow", start: 0x7fffffff, length: 0x7fffffff, exception: "ArrayIndexOutOfBoundsException"},
				{name: "past end", start: 3, length: 2, exception: "ArrayIndexOutOfBoundsException"},
				{name: "empty past end", start: 5, exception: "ArrayIndexOutOfBoundsException"},
				{name: "empty array past end", kind: "empty", length: 1, exception: "ArrayIndexOutOfBoundsException"},
				{name: "null array", kind: "null", length: 1, exception: "NullPointerException"},
				{name: "wrong type", kind: "string", length: 1, exception: "IllegalArgumentException"},
				{name: "memory error", length: 1, fail: true, exception: "RuntimeException"},
				{name: "short read", length: 2, short: true, exception: "RuntimeException"},
			} {
				if tc.short && slot != jniSetByteArrayRegion {
					continue
				}
				t.Run(tc.name, func(t *testing.T) {
					b := &arrayRegionBackend{regs: make(map[emu.Reg]uint64), memory: bytes.Repeat([]byte{0xaa}, 16), fail: tc.fail, short: tc.short}
					e := &Emulator{be: b, vm: dvm.NewVM()}
					data := []byte{1, 2, 3, 4}
					if tc.kind == "empty" {
						data = nil
					}
					ref := dvm.NewByteArray(e.vm, data)
					if tc.kind == "null" {
						ref = 0
					}
					if tc.kind == "string" {
						ref = dvm.NewString(e.vm, "abcd")
					}
					b.regs[emu.RegX1], b.regs[emu.RegX2], b.regs[emu.RegX3], b.regs[emu.RegX4] = uint64(ref), tc.start, tc.length, 4
					e.handleJNI(slot, b)
					if tc.exception != "" {
						ex := e.vm.ExceptionOccurred()
						if ex == nil || ex.Class.Name != "java/lang/"+tc.exception {
							t.Fatalf("exception=%v, want %s", ex, tc.exception)
						}
					} else if e.vm.ExceptionCheck() {
						t.Fatalf("unexpected exception: %v", e.vm.ExceptionOccurred())
					}
					wantMemory := bytes.Repeat([]byte{0xaa}, 16)
					wantArray := []byte{1, 2, 3, 4}
					if tc.kind == "empty" {
						wantArray = nil
					}
					n := int(int32(tc.length))
					if tc.exception == "" && n > 0 {
						start := int(int32(tc.start))
						if slot == jniGetByteArrayRegion {
							copy(wantMemory[4:], data[start:start+n])
						} else {
							copy(wantArray[start:start+n], bytes.Repeat([]byte{0xaa}, n))
						}
					}
					if !bytes.Equal(data, wantArray) || !bytes.Equal(b.memory, wantMemory) {
						t.Fatalf("array=%x want=%x; buffer=%x want=%x", data, wantArray, b.memory, wantMemory)
					}
					wantAccess := 0
					if (tc.exception == "" && n > 0) || tc.fail || tc.short {
						wantAccess = 1
					}
					if b.reads+b.writes != wantAccess {
						t.Fatalf("memory accesses=%d, want %d", b.reads+b.writes, wantAccess)
					}
				})
			}
		})
	}
}
