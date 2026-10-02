package kernel

import (
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

func TestSysSetsockoptFdAndOptionValidation(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	if got := sysSetsockopt(c, [6]uint64{99, solSocket, soReuseaddr, 0x4000, 4}); got != -EBADF {
		t.Fatalf("invalid fd=%d, want -EBADF", got)
	}
	c.fdTable()[3] = &openFile{path: "regular"}
	if got := sysSetsockopt(c, [6]uint64{3, solSocket, soReuseaddr, 0x4000, 4}); got != -ENOTSOCK {
		t.Fatalf("regular fd=%d, want -ENOTSOCK", got)
	}
	for _, file := range []*openFile{{path: "socket", chardev: true}, {dir: true}, {pipe: &pipePair{}}} {
		c.fdTable()[3] = file
		if got := sysSetsockopt(c, [6]uint64{3, solSocket, soReuseaddr, 0, 0}); got != -ENOTSOCK {
			t.Fatalf("non-socket %+v=%d, want ENOTSOCK", file, got)
		}
	}
	fd := sysSocket(c, [6]uint64{2, 1, 0})
	for _, tc := range []struct {
		level, option, addr, length uint64
		want                        int64
	}{
		{solSocket, soReuseaddr, 0, 4, -EFAULT},
		{solSocket, soReuseaddr, 0x4000, 0xffffffff, -EINVAL},
		{6, 1, 0x4000, 4, -ENOPROTOOPT},
		{solSocket, 3, 0x4000, 4, -ENOPROTOOPT},
	} {
		if got := sysSetsockopt(c, [6]uint64{uint64(fd), tc.level, tc.option, tc.addr, tc.length}); got != tc.want {
			t.Fatalf("args=%+v result=%d", tc, got)
		}
	}
	if got := sysSetsockopt(c, [6]uint64{uint64(fd), solSocket, soReuseaddr, 0x4000, 4}); got != -EFAULT {
		t.Fatalf("unmapped optval=%d, want -EFAULT", got)
	}
	if got := sysSetsockopt(c, [6]uint64{uint64(fd), solSocket, soReuseaddr, 0x4000, 2}); got != -EINVAL {
		t.Fatalf("short optlen=%d, want -EINVAL", got)
	}
	if got := sysSetsockopt(c, [6]uint64{uint64(fd), solSocket, 0x7fff, 0x4000, 4}); got != -ENOPROTOOPT {
		t.Fatalf("unknown option=%d, want -ENOPROTOOPT", got)
	}
}

func TestSysSetsockoptStoresSupportedBooleanOptions(t *testing.T) {
	b := newTestBackend()
	c := &Context{B: b, Mem: memory.NewSpace()}
	if err := c.Mem.Map(0x4000, 0x1000, emu.ProtRead, "optval"); err != nil {
		t.Fatal(err)
	}
	fd := sysSocket(c, [6]uint64{2, 1, 0})
	if err := b.MemWrite(0x4000, []byte{1, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	f := c.fdTable()[int32(fd)]
	if err := b.MemWrite(0x4100, []byte{1, 0, '/', 'x', 0}); err != nil {
		t.Fatal(err)
	}
	// An AF_UNIX connect with no listener fails, but the requested path is still
	// recorded so the descriptor keeps its identity.
	if got := sysConnect(c, [6]uint64{uint64(fd), 0x4100, 5}); got != -ENOENT || f.path != "/x" {
		t.Fatalf("connect=%d path=%q", got, f.path)
	}
	if got := sysSetsockopt(c, [6]uint64{uint64(fd), solSocket, soReuseaddr, 0x4000, 4}); got != 0 || !f.socket.reuseaddr {
		t.Fatalf("SO_REUSEADDR result=%d state=%v", got, f.socket.reuseaddr)
	}
	if got := sysSetsockopt(c, [6]uint64{uint64(fd), solSocket, soKeepalive, 0x4000, 4}); got != 0 || !f.socket.keepalive {
		t.Fatalf("enable SO_KEEPALIVE result=%d state=%v", got, f.socket.keepalive)
	}
	if err := b.MemWrite(0x4000, []byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if got := sysSetsockopt(c, [6]uint64{uint64(fd), solSocket, soKeepalive, 0x4000, 8}); got != 0 || f.socket.keepalive {
		t.Fatalf("SO_KEEPALIVE result=%d state=%v", got, f.socket.keepalive)
	}
}
