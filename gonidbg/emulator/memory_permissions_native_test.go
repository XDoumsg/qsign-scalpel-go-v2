//go:build unicorn && dynarmic

package emulator

import (
	"encoding/binary"
	"testing"
)

// mprotect inside a guest call must not turn JIT cache invalidation into
// an apparent function return before the following instructions execute.
func TestNativeMprotectResumesGuest(t *testing.T) {
	for _, engine := range []string{"unicorn", "dynarmic"} {
		t.Run(engine, func(t *testing.T) {
			e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			code := e.Alloc(4096, ProtAll)
			data := e.Alloc(4096, ProtRead|ProtWrite)
			// x0=data, x1=len, x2=prot; mov x8,#226; svc #0; mov x0,#42; ret
			words := []uint32{0xd2801c48, 0xd4000001, 0xd2800540, 0xd65f03c0}
			b := make([]byte, 4*len(words))
			for i, w := range words {
				binary.LittleEndian.PutUint32(b[i*4:], w)
			}
			if err := e.be.MemWrite(code, b); err != nil {
				t.Fatal(err)
			}
			got, err := e.CallFunc(code, data, 4096, ProtRead)
			if err != nil || got != 42 {
				t.Fatalf("result=%d err=%v", got, err)
			}
		})
	}
}

// Test guest CPU loads, not privileged host MemRead (which may bypass perms).
func TestNativeGuestReadPermissions(t *testing.T) {
	testGuestReadPermissions(t, []string{"unicorn", "dynarmic"})
}

func testGuestReadPermissions(t *testing.T, engines []string) {
	for _, engine := range engines {
		for _, mode := range []string{"readable", "none", "revoked", "unmapped"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				code := e.Alloc(4096, ProtAll)
				// ldr x0,[x0]; ret
				if err := e.be.MemWrite(code, []byte{0, 0, 0x40, 0xf9, 0xc0, 3, 0x5f, 0xd6}); err != nil {
					t.Fatal(err)
				}
				prot := ProtRead | ProtWrite
				if mode == "none" {
					prot = 0
				}
				data := e.Alloc(4096, prot)
				if mode != "none" {
					if err := e.be.MemWrite(data, []byte{42, 0, 0, 0, 0, 0, 0, 0}); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "revoked" {
					if err := e.be.MemProtect(data, 4096, 0); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "unmapped" {
					if err := e.be.MemUnmap(data, 4096); err != nil {
						t.Fatal(err)
					}
				}
				got, err := e.CallFunc(code, data)
				if mode == "readable" {
					if err != nil || got != 42 {
						t.Fatalf("load=%d err=%v", got, err)
					}
				} else if err == nil {
					t.Fatalf("guest load into %s unexpectedly succeeded: %d", mode, got)
				}
			})
		}
	}
}

func TestNativeGuestWriteAndExecutePermissions(t *testing.T) {
	testGuestWriteAndExecutePermissions(t, []string{"unicorn", "dynarmic"})
}

func testGuestWriteAndExecutePermissions(t *testing.T, engines []string) {
	for _, engine := range engines {
		for _, mode := range []string{"write", "readonly", "exec-revoked", "exec-unmapped"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				e, err := New(Config{Engine: engine, AssetRoot: "../assets"})
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				code := e.Alloc(4096, ProtAll)
				data := e.Alloc(4096, ProtRead|ProtWrite)
				words := []uint32{0xf9000001, 0xd65f03c0} // str x1,[x0]; ret
				if mode == "exec-revoked" || mode == "exec-unmapped" {
					words = []uint32{0xd2800540, 0xd65f03c0}
				}
				b := make([]byte, 4*len(words))
				for i, w := range words {
					binary.LittleEndian.PutUint32(b[4*i:], w)
				}
				if err := e.be.MemWrite(code, b); err != nil {
					t.Fatal(err)
				}
				if mode == "readonly" {
					if err := e.be.MemProtect(data, 4096, ProtRead); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "exec-revoked" || mode == "exec-unmapped" {
					if got, err := e.CallFunc(code); err != nil || got != 42 {
						t.Fatalf("warmup %d %v", got, err)
					}
					if mode == "exec-revoked" {
						err = e.be.MemProtect(code, 4096, ProtRead)
					} else {
						err = e.be.MemUnmap(code, 4096)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				_, err = e.CallFunc(code, data, 42)
				if mode == "write" {
					if err != nil {
						t.Fatal(err)
					}
				} else if err == nil {
					t.Fatal("forbidden access succeeded")
				}
				if mode == "write" || mode == "readonly" {
					b, err := e.be.MemRead(data, 8)
					if err != nil {
						t.Fatal(err)
					}
					want := uint64(0)
					if mode == "write" {
						want = 42
					}
					if got := binary.LittleEndian.Uint64(b); got != want {
						t.Fatalf("memory=%d want=%d", got, want)
					}
				}
			})
		}
	}
}
