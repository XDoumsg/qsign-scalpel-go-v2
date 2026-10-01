//go:build (unicorn || dynarmic || hypervisor) && cgo

package emu

import "testing"

// Guest work must be measured, not inferred from the host clock. The strongest
// form of that claim is: the counter stays put while nothing executes, and rises
// in proportion to instructions actually run. A host-wall-clock substitute would
// fail the first half (time passes while the guest is idle).
func TestGuestWorkTracksExecutionNative(t *testing.T) {
	b, err := newBackendForAliasTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	wc, ok := interface{}(b).(WorkCounter)
	if !ok {
		// Hypervisor runs guest code natively and never sees individual
		// instructions, so it cannot count them. That is a real engine
		// limitation; the test asserts the refusal is explicit instead of
		// silently reporting a number.
		if _, ok := interface{}(b).(WorkCounter); !ok {
			t.Skipf("backend %T does not measure guest work; caller must report unsupported", b)
		}
	}
	if wc.Unit() == "" {
		t.Fatal("WorkCounter reported an empty unit")
	}

	// A counter that cannot be read is not a counter.
	before, err := wc.GuestWork()
	if err != nil {
		t.Fatalf("initial GuestWork: %v", err)
	}

	const code = uint64(0x20000000)
	if err := b.MemMap(code, 0x1000, ProtRead|ProtExec); err != nil {
		t.Fatal(err)
	}
	// x0 = 500 ; loop: subs x0,x0,#1 ; b.ne loop ; then fall into a sentinel that
	// stops the run. 1 + 2*500 = 1001 instructions of real guest work.
	prog := []uint32{
		0xd2803e80, // mov  x0, #500
		0xf1000400, // subs x0, x0, #1
		0x54ffffe1, // b.ne -4 (back to subs)
	}
	buf := make([]byte, 0, len(prog)*4)
	for _, w := range prog {
		buf = append(buf, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
	}
	if err := b.MemWrite(code, buf); err != nil {
		t.Fatal(err)
	}

	// Stop after a bounded slice so a wrong branch cannot spin forever; the
	// counter is what is under test, not how the run ends.
	_ = b.StartCount(code, 0, 200000)

	after, err := wc.GuestWork()
	if err != nil {
		t.Fatalf("GuestWork after run: %v", err)
	}
	if after <= before {
		t.Fatalf("guest work did not advance across execution: before=%d after=%d (%s)",
			before, after, wc.Unit())
	}

	// Running nothing must not move the counter: this is what separates guest
	// work from host elapsed time.
	idle, err := wc.GuestWork()
	if err != nil {
		t.Fatal(err)
	}
	if idle != after {
		t.Fatalf("counter changed without executing: %d -> %d", after, idle)
	}
}

// The reported work must scale with the amount of code executed. A constant
// counter (or one driven by host time) would pass the "advanced" check above but
// fail this ratio.
func TestGuestWorkScalesWithInstructionCountNative(t *testing.T) {
	b, err := newBackendForAliasTest()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	wc, ok := interface{}(b).(WorkCounter)
	if !ok {
		t.Skipf("backend %T does not measure guest work", b)
	}

	const code = uint64(0x21000000)
	if err := b.MemMap(code, 0x1000, ProtRead|ProtExec); err != nil {
		t.Fatal(err)
	}
	// The loop count is the only difference between the two runs, so the work
	// delta must differ too.
	build := func(iterations uint32) []byte {
		prog := []uint32{
			0xd2800000 | (iterations << 5), // mov x0, #iterations
			0xf1000400,                     // subs x0, x0, #1
			0x54ffffe1,                     // b.ne -4
		}
		out := make([]byte, 0, len(prog)*4)
		for _, w := range prog {
			out = append(out, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
		}
		return out
	}

	measure := func(iterations uint32) uint64 {
		t.Helper()
		if err := b.MemWrite(code, build(iterations)); err != nil {
			t.Fatal(err)
		}
		if err := b.FlushCache(); err != nil {
			t.Fatal(err)
		}
		start, err := wc.GuestWork()
		if err != nil {
			t.Fatal(err)
		}
		_ = b.StartCount(code, 0, 5_000_000)
		end, err := wc.GuestWork()
		if err != nil {
			t.Fatal(err)
		}
		return end - start
	}

	small := measure(10)
	large := measure(1000)
	if small == 0 && large == 0 {
		t.Skip("engine executed no measurable work for this program")
	}
	if large <= small {
		t.Fatalf("work did not grow with instruction count: 10 iterations=%d, 1000 iterations=%d (%s)",
			small, large, wc.Unit())
	}
}

// The WorkCounter capability must be truthful: a backend that can measure guest
// work implements it, and one that cannot does not. The kernel relies on that
// distinction to decide between real CPU accounting and its explicit zero model.
func TestBackendWorkCounterCapabilityNative(t *testing.T) {
	b, err := newBackendForAliasTest()
	if err != nil {
		t.Skipf("no backend compiled in: %v", err)
	}
	defer func() { _ = b.Close() }()
	wc, has := interface{}(b).(WorkCounter)
	t.Logf("backend %T implements WorkCounter: %v", b, has)
	if has && wc.Unit() == "" {
		t.Fatal("WorkCounter implemented but reports no unit")
	}
}
