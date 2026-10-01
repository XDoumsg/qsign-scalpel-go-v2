//go:build (unicorn || dynarmic || hypervisor) && cgo

package emu

import "testing"

// Revoking execute permission must stop the guest executing there, even when the
// code was already translated by an earlier run.
//
// This is a real engine hazard rather than a hypothetical: Unicorn's
// uc_mem_protect changes the page permissions but leaves an already-translated
// block in its cache, so a warm page keeps running after execute permission is
// removed. The shim therefore flushes the translation cache as part of the
// protect step. Without that, a guest could keep running code from a page it no
// longer has any right to execute — the same class of hole the guest's own
// mapping checks exist to prevent.
//
// The test deliberately warms the block first. A cold page would pass on any
// engine because there is nothing cached to invalidate.
func TestProtectRevokesExecuteOnWarmBlockNative(t *testing.T) {
	b, err := newBackendForAliasTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	const code = uint64(0x30000000)
	if err := b.MemMap(code, 0x1000, ProtRead|ProtWrite|ProtExec); err != nil {
		t.Fatal(err)
	}
	// mov x0, #42 ; ret
	prog := []uint32{0xd2800540, 0xd65f03c0}
	buf := make([]byte, 8)
	for i, w := range prog {
		buf[4*i] = byte(w)
		buf[4*i+1] = byte(w >> 8)
		buf[4*i+2] = byte(w >> 16)
		buf[4*i+3] = byte(w >> 24)
	}
	if err := b.MemWrite(code, buf); err != nil {
		t.Fatal(err)
	}

	const sentinel = uint64(0x7fffffff)
	run := func() (uint64, error) {
		if err := b.RegWrite(RegLR, sentinel); err != nil {
			return 0, err
		}
		if err := b.Start(code, sentinel); err != nil {
			return 0, err
		}
		return b.RegRead(RegX0)
	}

	// Warm the translation so a cached block exists.
	if got, err := run(); err != nil || got != 42 {
		t.Fatalf("warmup: x0=%d err=%v", got, err)
	}

	// Drop execute permission only.
	if err := b.MemProtect(code, 0x1000, ProtRead); err != nil {
		t.Fatal(err)
	}

	if got, err := run(); err == nil {
		t.Fatalf("execution succeeded on a non-executable warm page (x0=%d): "+
			"the cached translation was not invalidated by MemProtect", got)
	}
}

// The same must hold after the mapping is torn down entirely: a cached block
// must not outlive the mapping it came from.
func TestUnmapRevokesExecuteOnWarmBlockNative(t *testing.T) {
	b, err := newBackendForAliasTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	const code = uint64(0x31000000)
	if err := b.MemMap(code, 0x1000, ProtRead|ProtWrite|ProtExec); err != nil {
		t.Fatal(err)
	}
	prog := []uint32{0xd2800540, 0xd65f03c0} // mov x0,#42 ; ret
	buf := make([]byte, 8)
	for i, w := range prog {
		buf[4*i] = byte(w)
		buf[4*i+1] = byte(w >> 8)
		buf[4*i+2] = byte(w >> 16)
		buf[4*i+3] = byte(w >> 24)
	}
	if err := b.MemWrite(code, buf); err != nil {
		t.Fatal(err)
	}
	const sentinel = uint64(0x7fffffff)
	run := func() (uint64, error) {
		if err := b.RegWrite(RegLR, sentinel); err != nil {
			return 0, err
		}
		if err := b.Start(code, sentinel); err != nil {
			return 0, err
		}
		return b.RegRead(RegX0)
	}
	if got, err := run(); err != nil || got != 42 {
		t.Fatalf("warmup: x0=%d err=%v", got, err)
	}
	if err := b.MemUnmap(code, 0x1000); err != nil {
		t.Fatal(err)
	}
	if got, err := run(); err == nil {
		t.Fatalf("execution succeeded on an unmapped page (x0=%d): "+
			"the cached translation outlived the mapping", got)
	}
}
