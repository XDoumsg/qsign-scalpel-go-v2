package kernel

import (
	"bytes"
	"errors"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

func prctlTestContext(t *testing.T) (*Context, *testBackend) {
	t.Helper()
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace(), Pid: 123}
	if err := c.Mem.Map(0x1000, 0x1000, emu.ProtRead|emu.ProtWrite, "prctl-test"); err != nil {
		t.Fatal(err)
	}
	return c, b
}

func TestPrctlNameRoundTrip(t *testing.T) {
	for _, input := range []string{"", "worker", "abcdefghijklmno", "abcdefghijklmnop-more", "a\x00trailing"} {
		t.Run(input, func(t *testing.T) {
			c, b := prctlTestContext(t)
			var s prctlState
			writeCString(t, b, 0x1000, input)
			if got := s.handle(c, [6]uint64{prSetName, 0x1000, 1, 2, 3}); got != 0 {
				t.Fatal(got)
			}
			b.MemWrite(0x1100, bytes.Repeat([]byte{0xcc}, 17))
			if got := s.handle(c, [6]uint64{prGetName, 0x1100, 1, 2, 3}); got != 0 {
				t.Fatal(got)
			}
			want := make([]byte, 17)
			name := bytes.SplitN([]byte(input), []byte{0}, 2)[0]
			if len(name) > 15 {
				name = name[:15]
			}
			copy(want, name)
			want[16] = 0xcc
			got, _ := b.MemRead(0x1100, 17)
			if !bytes.Equal(got, want) {
				t.Fatalf("got %x want %x", got, want)
			}
		})
	}
}

func TestPrctlNamesStayInContextAndThread(t *testing.T) {
	c, b := prctlTestContext(t)
	var s, other prctlState
	copy(s.initialName[:], "guest")
	tid := 1
	c.CurrentTID = func() int { return tid }
	writeCString(t, b, 0x1000, "worker")
	if got := s.handle(c, [6]uint64{prSetName, 0x1000}); got != 0 {
		t.Fatal(got)
	}
	check := func(state *prctlState, want string) {
		t.Helper()
		if got := state.handle(c, [6]uint64{prGetName, 0x1100}); got != 0 {
			t.Fatal(got)
		}
		got, _ := b.MemRead(0x1100, 16)
		if string(bytes.TrimRight(got, "\x00")) != want {
			t.Fatalf("name %q want %q", got, want)
		}
	}
	check(&s, "worker")
	tid = 2
	check(&s, "guest")
	tid = 1
	check(&s, "worker")
	check(&other, "")
}

func TestPrctlNameFaultsAndBoundaries(t *testing.T) {
	c, b := prctlTestContext(t)
	var s prctlState
	writeCString(t, b, 0x1ffe, "x")
	if got := s.handle(c, [6]uint64{prSetName, 0x1ffe}); got != 0 {
		t.Fatalf("NUL at mapping boundary: %d", got)
	}
	for _, a := range [][6]uint64{
		{prSetName, 0}, {prGetName, 0}, {prSetName, 0x2000},
		{prGetName, 0x1ff1}, {prGetName, ^uint64(0) - 7},
	} {
		if got := s.handle(c, a); got != -EFAULT {
			t.Fatalf("args %x: %d", a, got)
		}
	}
	// Even though only 15 bytes are retained, Linux reads the sixteenth byte
	// before forcing the terminal NUL for a non-terminated input.
	b.MemWrite(0x1ff1, bytes.Repeat([]byte{'z'}, 15))
	if got := s.handle(c, [6]uint64{prSetName, 0x1ff1}); got != -EFAULT {
		t.Fatalf("unreadable sixteenth byte: %d", got)
	}
	b.MemWrite(0x1fff, []byte{'z'})
	if got := s.handle(c, [6]uint64{prSetName, 0x1fff}); got != -EFAULT {
		t.Fatal(got)
	}
	if got := s.handle(c, [6]uint64{prGetName, 0x1100}); got != 0 {
		t.Fatal(got)
	}
	got, _ := b.MemRead(0x1100, 16)
	if got[0] != 'x' || got[1] != 0 {
		t.Fatalf("failed SET changed name: %q", got)
	}
	c.Mem.Protect(0x1000, 0x1000, emu.ProtRead)
	if got := s.handle(c, [6]uint64{prGetName, 0x1100}); got != -EFAULT {
		t.Fatal(got)
	}
	c.Mem.Protect(0x1000, 0x1000, emu.ProtWrite)
	if got := s.handle(c, [6]uint64{prSetName, 0x1000}); got != -EFAULT {
		t.Fatal(got)
	}
}

type prctlFaultBackend struct {
	*testBackend
}

func (b *prctlFaultBackend) MemRead(uint64, uint64) ([]byte, error) {
	return nil, errors.New("read fault")
}
func (b *prctlFaultBackend) MemWrite(uint64, []byte) error {
	return errors.New("write fault")
}

func TestPrctlBackendFaultsAndInvalidOption(t *testing.T) {
	c, b := prctlTestContext(t)
	c.B = &prctlFaultBackend{b}
	var s prctlState
	for _, option := range []uint64{prSetName, prGetName} {
		if got := s.handle(c, [6]uint64{option, 0x1000}); got != -EFAULT {
			t.Fatal(got)
		}
	}
	for _, option := range []uint64{0, 0xdeadbeef, ^uint64(0)} {
		if got := s.handle(c, [6]uint64{option, 0x1000}); got != -EINVAL {
			t.Fatalf("option %#x: %d", option, got)
		}
	}
	c.B = b
	if got := s.handle(c, [6]uint64{1<<32 | prGetName, 0x1000}); got != 0 {
		t.Fatalf("int option truncation: %d", got)
	}
}

// PR_SET_VMA is how Android names anonymous mappings. The names are diagnostic,
// but the call must still answer like the kernel so a caller that branches on
// the result behaves the same way it would on a device.
func TestPrctlSetVMAAnonName(t *testing.T) {
	c, b := prctlTestContext(t)
	var s prctlState
	writeCString(t, b, 0x1000, "[anon:libc_malloc]")

	// The shape bionic actually emits: name a live mapping, name reset (NULL),
	// and a zero-length range.
	cases := []struct {
		name string
		args [6]uint64
		want int64
	}{
		{"name a mapped range", [6]uint64{prSetVMA, prSetVMAAnonName, 0x1000, 0x1000, 0x1000}, 0},
		{"name reset with NULL", [6]uint64{prSetVMA, prSetVMAAnonName, 0x1000, 0x1000, 0}, 0},
		{"zero length names nothing", [6]uint64{prSetVMA, prSetVMAAnonName, 0x1000, 0, 0x1000}, 0},
		{"unmapped range", [6]uint64{prSetVMA, prSetVMAAnonName, 0x90000, 0x1000, 0x1000}, -EINVAL},
		{"unknown attribute", [6]uint64{prSetVMA, 99, 0x1000, 0x1000, 0x1000}, -EINVAL},
		{"unreadable name pointer", [6]uint64{prSetVMA, prSetVMAAnonName, 0x1000, 0x1000, 0x90000}, -EFAULT},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.handle(c, tc.args); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}
