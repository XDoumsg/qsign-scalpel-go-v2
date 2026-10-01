//go:build unicorn && dynarmic

package emulator

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNativeTimesAndMincore(t *testing.T) {
	testTimesAndMincore(t, []string{"unicorn", "dynarmic"})
}

func testTimesAndMincore(t *testing.T, engines []string) {
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			// mov x8,x6; svc #0; ret -- syscall number supplied as seventh argument.
			words := []uint32{0xaa0603e8, 0xd4000001, 0xd65f03c0}
			b := make([]byte, 12)
			for i, w := range words {
				binary.LittleEndian.PutUint32(b[4*i:], w)
			}
			if err := e.be.MemWrite(code, b); err != nil {
				t.Fatal(err)
			}
			call := func(n uint64, a ...uint64) int64 {
				args := make([]uint64, 7)
				copy(args, a)
				args[6] = n
				v, err := e.CallFunc(code, args...)
				if err != nil {
					t.Fatal(err)
				}
				return int64(v)
			}
			out := e.Alloc(4096, ProtRead|ProtWrite)
			if err := e.be.MemWrite(out, bytes.Repeat([]byte{0xaa}, 40)); err != nil {
				t.Fatal(err)
			}
			if v := call(153, out); v < 0 {
				t.Fatalf("times=%d", v)
			}
			got, err := e.be.MemRead(out, 40)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:32], make([]byte, 32)) || !bytes.Equal(got[32:], bytes.Repeat([]byte{0xaa}, 8)) {
				t.Fatalf("tms=%x", got)
			}
			if v := call(153, 0); v < 0 {
				t.Fatalf("null times=%d", v)
			}
			if v := call(153, 0xdead0000); v != -14 {
				t.Fatalf("invalid times=%d", v)
			}
			addr := call(222, 0, 8192, 0, 0x22, ^uint64(0), 0)
			if addr < 0 {
				t.Fatal(addr)
			}
			if v := call(232, uint64(addr), 4097, out); v != 0 {
				t.Fatal(v)
			}
			got, err = e.be.MemRead(out, 2)
			if err != nil || !bytes.Equal(got, []byte{1, 1}) {
				t.Fatalf("vec=%x %v", got, err)
			}
			for _, tc := range []struct {
				name string
				n    uint64
				args []uint64
				want int64
			}{
				{"clock invalid pointer", 113, []uint64{0, 0xdead0000}, -14},
				{"clock PROT_NONE", 113, []uint64{0, uint64(addr)}, -14},
				{"timezone PROT_NONE", 169, []uint64{0, uint64(addr)}, -14},
				{"rusage PROT_NONE", 165, []uint64{0, uint64(addr)}, -14},
				{"timeval invalid pointer", 169, []uint64{0xdead0000, 0}, -14},
				{"rusage invalid pointer", 165, []uint64{0, 0xdead0000}, -14},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if v := call(tc.n, tc.args...); v != tc.want {
						t.Fatalf("got=%d want=%d", v, tc.want)
					}
				})
			}
			for _, tc := range []struct{ n, size uint64 }{{113, 16}, {165, 144}} {
				if err := e.be.MemWrite(out, bytes.Repeat([]byte{0xaa}, int(tc.size+8))); err != nil {
					t.Fatal(err)
				}
				if v := call(tc.n, 0, out); v != 0 {
					t.Fatalf("syscall %d=%d", tc.n, v)
				}
				data, err := e.be.MemRead(out, tc.size+8)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(data[tc.size:], bytes.Repeat([]byte{0xaa}, 8)) {
					t.Fatal("output overrun")
				}
				if tc.n == 113 && binary.LittleEndian.Uint64(data[8:]) >= 1000000000 {
					t.Fatal("invalid nanoseconds")
				}
			}
			if v := call(226, uint64(addr), 4096, 1); v != 0 {
				t.Fatal(v)
			}
			if v := call(113, 0, uint64(addr)); v != -14 {
				t.Fatalf("readonly=%d", v)
			}
			if v := call(226, uint64(addr), 4096, 3); v != 0 {
				t.Fatal(v)
			}
			if v := call(165, 0, uint64(addr)+4096-143); v != -14 {
				t.Fatalf("cross-page=%d", v)
			}
			if v := call(215, uint64(addr)+4096, 4096); v != 0 {
				t.Fatal(v)
			}
			if v := call(232, uint64(addr), 8192, out); v != -12 {
				t.Fatalf("hole mincore=%d", v)
			}
		})
	}
}
