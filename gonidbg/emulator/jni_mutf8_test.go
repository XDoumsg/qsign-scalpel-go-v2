package emulator

import (
	"bytes"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

func TestModifiedUTF8Encoding(t *testing.T) {
	for _, tc := range []struct {
		s string
		b []byte
	}{{"ABC", []byte("ABC")}, {"\x00", []byte{0xc0, 0x80}}, {"中", []byte{0xe4, 0xb8, 0xad}}, {"😀", []byte{0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80}}} {
		if got := encodeModifiedUTF8(tc.s); !bytes.Equal(got, tc.b) {
			t.Fatalf("encode %q=%x", tc.s, got)
		}
		if got, err := decodeModifiedUTF8(string(tc.b)); err != nil || got != tc.s {
			t.Fatalf("decode=%q %v", got, err)
		}
	}
	for _, s := range []string{"\xc0\x81", "\xed\xa0\xbd", "\xf0\x9f\x98\x80", "\xe4\xb8"} {
		if _, err := decodeModifiedUTF8(s); err == nil {
			t.Fatalf("accepted unsupported %x", s)
		}
	}
}
func TestJNIStringLengths(t *testing.T) {
	b := &exceptionBackend{regs: map[emu.Reg]uint64{}}
	e := &Emulator{be: b, vm: dvm.NewVM()}
	b.regs[emu.RegX1] = uint64(dvm.NewString(e.vm, "A\x00😀"))
	e.handleJNI(164, b)
	if b.regs[emu.RegX0] != 4 {
		t.Fatal("UTF16 length", b.regs[emu.RegX0])
	}
	e.handleJNI(jniGetStringUTFLength, b)
	if b.regs[emu.RegX0] != 9 {
		t.Fatal("MUTF8 length", b.regs[emu.RegX0])
	}
}
