package emulator

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/kernel"
)

type profileIdentityBackend struct {
	auxvRandomBackend
	regs map[emu.Reg]uint64
}

func (b *profileIdentityBackend) RegRead(r emu.Reg) (uint64, error) { return b.regs[r], nil }
func (b *profileIdentityBackend) RegWrite(r emu.Reg, v uint64) error {
	b.regs[r] = v
	return nil
}

func TestProfileUIDConsistentAcrossStatusSyscallsAndAuxv(t *testing.T) {
	t.Setenv("GONIDBG_AUXV_TRACE", "")
	for _, tc := range []struct {
		name string
		uid  int32
		want uint64
	}{
		{"default", 0, 10000},
		{"configured", 10198, 10198},
		{"negative_fallback", -1, 10000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &profileIdentityBackend{auxvRandomBackend: auxvRandomBackend{data: map[uint64][]byte{}}, regs: map[emu.Reg]uint64{}}
			e := newRandomEmulator(&b.auxvRandomBackend)
			e.be = b
			e.cfg.UID = tc.uid
			if err := registerHostFns(e); err != nil {
				t.Fatal(err)
			}
			ctx := &kernel.Context{B: b, VFS: e.fs, UID: e.cfg.UID}
			for _, nr := range []uint64{kernel.SYS_getuid, kernel.SYS_geteuid} {
				b.regs[emu.RegX8] = nr
				ctx.Dispatch()
				if got := b.regs[emu.RegX0]; got != tc.want {
					t.Fatalf("syscall %d: got %d want %d", nr, got, tc.want)
				}
			}
			auxv, err := e.fs.Read("/proc/self/auxv")
			if err != nil {
				t.Fatal(err)
			}
			values := map[uint64]uint64{}
			for off := 0; off+16 <= len(auxv); off += 16 {
				values[binary.LittleEndian.Uint64(auxv[off:])] = binary.LittleEndian.Uint64(auxv[off+8:])
			}
			for _, key := range []uint64{atUID, atEUID} {
				if values[key] != tc.want || e.auxv[key] != tc.want {
					t.Fatalf("auxv key %d: file=%d getauxval=%d want=%d", key, values[key], e.auxv[key], tc.want)
				}
			}
			status, err := e.fs.Read("/proc/self/status")
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("Uid:\t%d\t%d\t%d\t%d\n", tc.want, tc.want, tc.want, tc.want)
			if !strings.Contains(string(status), want) {
				t.Fatalf("status lacks %q: %s", want, status)
			}
			e.fs.SetFallback(func(path string) ([]byte, bool, error) {
				return []byte("custom status"), path == "/proc/self/status", nil
			})
			status, err = e.fs.Read("/proc/self/status")
			if err != nil || string(status) != "custom status" {
				t.Fatalf("resolver precedence changed: %q, %v", status, err)
			}
		})
	}
}
