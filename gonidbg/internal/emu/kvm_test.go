//go:build kvm && linux && arm64 && cgo

package emu

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run hardware cases in bounded children: even a broken Stop followed by a
// blocked cleanup cannot hang the outer test runner.
func kvmTestChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv("GONIDBG_KVM_TEST") != "1" {
		t.Skip("set GONIDBG_KVM_TEST=1 on Linux ARM64 with /dev/kvm")
	}
	if os.Getenv("GONIDBG_KVM_TEST_CHILD") == t.Name() {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=12s")
	cmd.Env = append(os.Environ(), "GONIDBG_KVM_TEST_CHILD="+t.Name())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hardware child failed: %v\n%s", err, output)
	}
	t.Log(string(output))
	return false
}

// These tests require real Linux ARM64 KVM. Set GONIDBG_KVM_TEST=1 explicitly;
// absent KVM is not a passing hardware validation result.
func kvmTestBackend(t *testing.T) Backend {
	t.Helper()
	if os.Getenv("GONIDBG_KVM_TEST") != "1" {
		t.Skip("set GONIDBG_KVM_TEST=1 on Linux ARM64 with /dev/kvm")
	}
	b, err := NewNamed("kvm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	})
	return b
}
func kvmTestCode(t *testing.T, b Backend, addr uint64, words ...uint32) {
	t.Helper()
	data := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(data[i*4:], w)
	}
	if err := b.MemWrite(addr, data); err != nil {
		t.Fatal(err)
	}
	if err := b.FlushCache(); err != nil {
		t.Fatal(err)
	}
}
func TestKvmSvcContextAndIsolation(t *testing.T) {
	if !kvmTestChild(t) {
		return
	}
	a := kvmTestBackend(t)
	b := kvmTestBackend(t)
	const base = 0x100000
	for _, be := range []Backend{a, b} {
		if err := be.MemMap(base, 0x2000, ProtAll); err != nil {
			t.Fatal(err)
		}
	}
	// MOV X0,#7; SVC #0x42; ADD X0,X0,#1; NOP (until).
	kvmTestCode(t, a, base, 0xd28000e0, 0xd4000841, 0x91000400, 0xd503201f)
	kvmTestCode(t, b, base, 0xd2800120, 0xd503201f)
	var saved CPUContext
	calls := 0
	_, err := a.HookInterrupt(func(be Backend, swi uint32) {
		calls++
		if swi != 0x42 {
			t.Errorf("SVC immediate %x", swi)
		}
		pc, e := be.RegRead(RegPC)
		if e != nil || pc != base+8 {
			t.Errorf("callback PC=%x err=%v", pc, e)
		}
		saved, e = be.SaveContext()
		if e != nil {
			t.Error(e)
		}
		if e = be.RegWrite(RegX0, 40); e != nil {
			t.Error(e)
		}
		if e = be.Stop(); e != nil {
			t.Error(e)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Start(base, base+12); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || saved == nil {
		t.Fatal("missing callback/context")
	}
	defer saved.Free()
	if err = a.RestoreContext(saved); err != nil {
		t.Fatal(err)
	}
	if err = a.Start(base+8, base+12); err != nil {
		t.Fatal(err)
	}
	if v, e := a.RegRead(RegX0); e != nil || v != 8 {
		t.Fatalf("restored result %d %v", v, e)
	}
	if pc, e := a.RegRead(RegPC); e != nil || pc != base+12 {
		t.Fatalf("until pc %x %v", pc, e)
	}
	if err = b.Start(base, base+4); err != nil {
		t.Fatal(err)
	}
	if v, e := b.RegRead(RegX0); e != nil || v != 9 {
		t.Fatalf("isolated result %d %v", v, e)
	}
}
func TestKvmMemoryProtectAndRemap(t *testing.T) {
	if !kvmTestChild(t) {
		return
	}
	b := kvmTestBackend(t)
	const base = 0x200000
	if err := b.MemMap(base, 0x3000, ProtAll); err != nil {
		t.Fatal(err)
	}
	// STR X0,[X1]; NOP
	kvmTestCode(t, b, base, 0xf9000020, 0xd503201f)
	if err := b.RegWrite(RegX1, base+0x1000); err != nil {
		t.Fatal(err)
	}
	if err := b.RegWrite(RegX0, 0x1234); err != nil {
		t.Fatal(err)
	}
	if err := b.MemProtect(base+0x1000, 0x1000, ProtRead); err != nil {
		t.Fatal(err)
	}
	faults := 0
	_, err := b.HookMemInvalid(func(Backend, int, uint64, int, int64) bool { faults++; return false })
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Start(base, base+4); err == nil {
		t.Fatal("write to read-only page succeeded")
	}
	if faults != 1 {
		t.Fatalf("fault callbacks %d", faults)
	}
	if err = b.MemProtect(base+0x1000, 0x1000, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	if err = b.Start(base, base+4); err != nil {
		t.Fatal(err)
	}
	data, err := b.MemRead(base+0x1000, 8)
	if err != nil || binary.LittleEndian.Uint64(data) != 0x1234 {
		t.Fatalf("write result %x %v", data, err)
	}
	if err = b.MemUnmap(base+0x1000, 0x1000); err != nil {
		t.Fatal(err)
	}
	if err = b.MemMap(base+0x1000, 0x1000, ProtRead|ProtWrite); err != nil {
		t.Fatal(err)
	}
	data, err = b.MemRead(base+0x1000, 8)
	if err != nil || binary.LittleEndian.Uint64(data) != 0 {
		t.Fatalf("remap not zero %x %v", data, err)
	}
}
func TestKvmCloseWhileRunning(t *testing.T) {
	if !kvmTestChild(t) {
		return
	}
	b := kvmTestBackend(t)
	const base = 0x400000
	if err := b.MemMap(base, 0x1000, ProtAll); err != nil {
		t.Fatal(err)
	}
	// SVC notifies the host we have actually entered execution, then tight loop.
	kvmTestCode(t, b, base, 0xd4000001, 0x14000000)
	entered := make(chan struct{})
	_, err := b.HookInterrupt(func(Backend, uint32) { close(entered) })
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- b.Start(base, 0) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("guest did not enter")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- b.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not interrupt KVM_RUN")
	}
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestKvmExternalStopAndRestart(t *testing.T) {
	if !kvmTestChild(t) {
		return
	}
	b := kvmTestBackend(t)
	const base = 0x300000
	if err := b.MemMap(base, 0x1000, ProtAll); err != nil {
		t.Fatal(err)
	}
	kvmTestCode(t, b, base, 0x14000000) // B . : no synchronous exception exits
	done := make(chan error, 1)
	go func() { done <- b.Start(base, 0) }()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			goto stopped
		case <-ticker.C:
			if err := b.Stop(); err != nil {
				t.Fatal(err)
			}
		case <-timer.C:
			t.Fatal("KVM_RUN did not stop within five seconds")
		}
	}
stopped:
	kvmTestCode(t, b, base, 0xd28000a0, 0xd503201f)
	if err := b.Start(base, base+4); err != nil {
		t.Fatal(err)
	}
	if v, err := b.RegRead(RegX0); err != nil || v != 5 {
		t.Fatalf("restart %d %v", v, err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.RegRead(RegPC); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("read after close: %v", err)
	}
}
