//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"testing"
)

func TestNativeFiberTLSAndErrno(t *testing.T) {
	testFiberTLSAndErrno(t, []string{"unicorn", "dynarmic"})
}

func testFiberTLSAndErrno(t *testing.T, engines []string) {
	t.Setenv("GONIDBG_CLEAR_ERRNO_ON_SUCCESS", "false")
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			mainTLS, err := e.be.RegRead(emu.RegTPIDR_EL0)
			if err != nil {
				t.Fatal(err)
			}
			write32 := func(a uint64, v uint32) {
				d := make([]byte, 4)
				binary.LittleEndian.PutUint32(d, v)
				if err := e.be.MemWrite(a, d); err != nil {
					t.Fatal(err)
				}
			}
			read32 := func(a uint64) uint32 {
				d, err := e.be.MemRead(a, 4)
				if err != nil {
					t.Fatal(err)
				}
				return binary.LittleEndian.Uint32(d)
			}
			write32(e.errno, 77)
			code := e.Alloc(4096, ProtAll)
			// mov x8,#113; svc #0; mrs x1,tpidr_el0; str x1,[x1]; ret.
			// Initial x0=999 selects an invalid clock and sets this fiber's errno.
			words := []uint32{0xd2800e28, 0xd4000001, 0xd53bd041, 0xf9000021, 0xd65f03c0}
			buf := make([]byte, 4*len(words))
			for i, w := range words {
				binary.LittleEndian.PutUint32(buf[4*i:], w)
			}
			if err := e.be.MemWrite(code, buf); err != nil {
				t.Fatal(err)
			}
			fibers := make([]*fiber, 2)
			for i := range fibers {
				stack := e.Alloc(4096, ProtRead|ProtWrite)
				fibers[i] = &fiber{id: i + 1, routine: code, arg: 999, sp: stack + 4096, tls: e.Alloc(4096, ProtRead|ProtWrite), errno: e.Alloc(4, ProtRead|ProtWrite), state: fsRunnable}
			}
			write32(fibers[1].errno, 88)
			for i, f := range fibers {
				if err := e.runFiberSlice(f); err != nil {
					t.Fatal(err)
				}
				if f.state != fsDone {
					pc, _ := e.be.RegRead(emu.RegPC)
					t.Fatalf("fiber did not return: state=%v pc=%x sentinel=%x", f.state, pc, sentinel)
				}
				if read32(f.errno) != 22 {
					t.Fatal("fiber errno not EINVAL")
				}
				if i == 0 && read32(fibers[1].errno) != 88 {
					t.Fatal("other fiber errno changed")
				}
				data, err := e.be.MemRead(f.tls, 8)
				if err != nil || binary.LittleEndian.Uint64(data) != f.tls {
					t.Fatalf("TLS observation %x %v", data, err)
				}
				tls, err := e.be.RegRead(emu.RegTPIDR_EL0)
				if err != nil || tls != mainTLS {
					t.Fatal("main TLS not restored")
				}
				if read32(e.errno) != 77 || e.kctx.ErrnoAddr != e.errno {
					t.Fatal("main errno not restored")
				}
			}
		})
	}
}
