package kernel

import (
	"bytes"
	guestprofile "github.com/sisi0318/gonidbg/profile"
	"testing"
)

func TestUnameUsesSharedProfile(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b}
	const addr = 0x1000
	if got := sysUname(c, [6]uint64{addr}); got != 0 {
		t.Fatalf("uname = %d", got)
	}
	data, err := b.MemRead(addr, 6*65)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range guestprofile.Uname() {
		field := data[i*65 : (i+1)*65]
		if got := string(bytes.TrimRight(field, "\x00")); got != want {
			t.Fatalf("uname[%d] = %q, want %q", i, got, want)
		}
		if field[64] != 0 {
			t.Fatalf("uname[%d] not terminated", i)
		}
	}
}
