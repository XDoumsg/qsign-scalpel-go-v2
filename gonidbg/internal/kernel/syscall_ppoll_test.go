package kernel

import (
	"encoding/binary"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"testing"
	"time"
)

func pollTestContext(t *testing.T) (*Context, *testBackend) {
	t.Helper()
	b := newTestBackend()
	m := memory.NewSpace()
	if err := m.Map(0x1000, 0x2000, emu.ProtRead|emu.ProtWrite, "poll"); err != nil {
		t.Fatal(err)
	}
	return &Context{B: b, Mem: m}, b
}
func pollRow(b *testBackend, addr uint64, fd int32, events uint16) {
	var row [8]byte
	binary.LittleEndian.PutUint32(row[:], uint32(fd))
	binary.LittleEndian.PutUint16(row[4:], events)
	binary.LittleEndian.PutUint16(row[6:], 0xffff)
	_ = b.MemWrite(addr, row[:])
}
func TestPpollABIReadiness(t *testing.T) {
	c, b := pollTestContext(t)
	pair := &pipePair{data: []byte("x")}
	c.fdTable()[10] = &openFile{}
	c.fdTable()[11] = &openFile{pipe: pair, pipeRead: true}
	c.fdTable()[12] = &openFile{socket: &socketState{}}
	for i, fd := range []int32{10, 11, 12, 99, -1} {
		pollRow(b, 0x1000+uint64(i*8), fd, pollIn|pollOut)
	}
	if got := sysPpoll(c, [6]uint64{0x1000, 5, 0x2000}); got != 3 {
		t.Fatalf("poll=%d", got)
	}
	for i, want := range []uint16{pollIn | pollOut, pollIn | pollHup, 0, pollNval, 0} {
		row, _ := b.MemRead(0x1000+uint64(i*8), 8)
		if got := binary.LittleEndian.Uint16(row[6:]); got != want {
			t.Fatalf("row%d=%x want%x", i, got, want)
		}
		if binary.LittleEndian.Uint16(row[4:]) != pollIn|pollOut {
			t.Fatal("events overwritten")
		}
	}
	c.fdTable()[13] = &openFile{pipe: pair}
	if got := c.pollReadiness(11, pollIn); got != pollIn {
		t.Fatal(got)
	}
	pair.data = nil
	if got := c.pollReadiness(11, pollIn); got != 0 {
		t.Fatal(got)
	}
	if got := c.pollReadiness(13, pollOut); got != pollOut {
		t.Fatal(got)
	}
	delete(c.files, 11)
	if got := c.pollReadiness(13, 0); got != pollErr {
		t.Fatal(got)
	}
}
func TestPpollWaitAndErrors(t *testing.T) {
	c, b := pollTestContext(t)
	var ts [16]byte
	binary.LittleEndian.PutUint64(ts[8:], 123)
	_ = b.MemWrite(0x2000, ts[:])
	calls := 0
	c.PollWait = func(d time.Duration) int64 {
		calls++
		if d != 123 {
			t.Fatal(d)
		}
		return 0
	}
	if got := sysPpoll(c, [6]uint64{0, 0, 0x2000}); got != 0 || calls != 1 {
		t.Fatalf("%d calls%d", got, calls)
	}
	pair := &pipePair{}
	c.fdTable()[10] = &openFile{pipe: pair, pipeRead: true}
	c.fdTable()[11] = &openFile{pipe: pair}
	pollRow(b, 0x1000, 10, pollIn)
	c.PollWait = func(time.Duration) int64 { pair.data = []byte("ok"); return 0 }
	if got := sysPpoll(c, [6]uint64{0x1000, 1, 0x2000}); got != 1 {
		t.Fatal(got)
	}
	for _, ns := range []uint64{1e9, ^uint64(0)} {
		binary.LittleEndian.PutUint64(ts[8:], ns)
		_ = b.MemWrite(0x2000, ts[:])
		if got := sysPpoll(c, [6]uint64{0, 0, 0x2000}); got != -EINVAL {
			t.Fatal(got)
		}
	}
	if got := sysPpoll(c, [6]uint64{0, 0, 0x9000}); got != -EFAULT {
		t.Fatal(got)
	}
	if got := sysPpoll(c, [6]uint64{0, 1025}); got != -EINVAL {
		t.Fatal(got)
	}
	_ = b.MemWrite(0x2000, make([]byte, 16))
	c.Mem.Munmap(0x1000, 0x1000)
	_ = c.Mem.Map(0x1000, 0x1000, emu.ProtRead, "readonly")
	if got := sysPpoll(c, [6]uint64{0x1000, 1, 0x2000}); got != -EFAULT {
		t.Fatal(got)
	}
}
func TestRecvfromNoPeerIsNotEOF(t *testing.T) {
	c, _ := pollTestContext(t)
	c.fdTable()[10] = &openFile{socket: &socketState{}}
	c.fdTable()[11] = &openFile{}
	for _, tc := range []struct {
		fd   uint64
		want int64
	}{{10, -EAGAIN}, {11, -ENOTSOCK}, {99, -EBADF}} {
		if got := sysRecvfrom(c, [6]uint64{tc.fd, 0x1000, 4}); got != tc.want {
			t.Fatal(got)
		}
	}
}

// An unpeered socket can never change its revents, so a timeout spent on it
// models a transition this kernel cannot produce. Waiting must be skipped.
func TestPpollUnpeeredSocketDoesNotWait(t *testing.T) {
	c, b := pollTestContext(t)
	// A connected-looking AF_UNIX socket: sysConnect only records a path, so it
	// still has no transport and no way to become readable or writable.
	c.fdTable()[3] = &openFile{path: "socket", chardev: true, socket: &socketState{}}
	var ts [16]byte
	binary.LittleEndian.PutUint64(ts[8:], uint64(250*time.Millisecond))
	_ = b.MemWrite(0x2000, ts[:])
	pollRow(b, 0x1000, 3, 0)

	calls := 0
	c.PollWait = func(time.Duration) int64 { calls++; return 0 }
	if got := sysPpoll(c, [6]uint64{0x1000, 1, 0x2000}); got != 0 {
		t.Fatalf("poll=%d", got)
	}
	if calls != 0 {
		t.Fatalf("waited %d times on an unpeered socket", calls)
	}
	// revents is still written, and must stay zero: nothing was ready.
	row, _ := b.MemRead(0x1000, 8)
	if got := binary.LittleEndian.Uint16(row[6:]); got != 0 {
		t.Fatalf("revents=%x", got)
	}
}

// A pipe reader genuinely blocks until a writer sends or closes, which is a
// transition this kernel does model. The wait must survive the change above.
func TestPpollPipeStillWaits(t *testing.T) {
	c, b := pollTestContext(t)
	pair := &pipePair{}
	c.fdTable()[10] = &openFile{pipe: pair, pipeRead: true}
	c.fdTable()[11] = &openFile{pipe: pair}
	var ts [16]byte
	binary.LittleEndian.PutUint64(ts[8:], uint64(250*time.Millisecond))
	_ = b.MemWrite(0x2000, ts[:])
	pollRow(b, 0x1000, 10, pollIn)

	calls := 0
	c.PollWait = func(time.Duration) int64 { calls++; pair.data = []byte("x"); return 0 }
	if got := sysPpoll(c, [6]uint64{0x1000, 1, 0x2000}); got != 1 {
		t.Fatalf("poll=%d", got)
	}
	if calls != 1 {
		t.Fatalf("pipe reader waited %d times, want 1", calls)
	}
}

// poll(NULL, 0, timeout) is the portable sleep: with no descriptors the timeout
// is the entire contract, so the wait must be kept even though nothing can
// become ready.
func TestPpollNoDescriptorsStillSleeps(t *testing.T) {
	c, b := pollTestContext(t)
	var ts [16]byte
	binary.LittleEndian.PutUint64(ts[8:], uint64(250*time.Millisecond))
	_ = b.MemWrite(0x2000, ts[:])

	calls := 0
	c.PollWait = func(time.Duration) int64 { calls++; return 0 }
	if got := sysPpoll(c, [6]uint64{0, 0, 0x2000}); got != 0 {
		t.Fatalf("poll=%d", got)
	}
	if calls != 1 {
		t.Fatalf("poll(NULL,0,t) waited %d times, want 1", calls)
	}
}

// A missing fd is POLLNVAL immediately and cannot change either; a mixed set
// containing a real pipe must still wait.
func TestPpollMixedSetWaitsForPipe(t *testing.T) {
	c, b := pollTestContext(t)
	pair := &pipePair{}
	c.fdTable()[10] = &openFile{socket: &socketState{}}
	c.fdTable()[11] = &openFile{pipe: pair, pipeRead: true}
	c.fdTable()[12] = &openFile{pipe: pair}
	var ts [16]byte
	binary.LittleEndian.PutUint64(ts[8:], uint64(250*time.Millisecond))
	_ = b.MemWrite(0x2000, ts[:])
	pollRow(b, 0x1000, 10, 0)
	pollRow(b, 0x1008, 11, pollIn)

	calls := 0
	c.PollWait = func(time.Duration) int64 { calls++; pair.data = []byte("x"); return 0 }
	if got := sysPpoll(c, [6]uint64{0x1000, 2, 0x2000}); got != 1 {
		t.Fatalf("poll=%d", got)
	}
	if calls != 1 {
		t.Fatalf("mixed set waited %d times, want 1", calls)
	}
}

// A socket whose connect failed must report POLLERR to a polling caller and
// must not park. Reporting success from connect while readiness stayed
// permanently zero is what stranded a polling caller in a retry loop.
func TestPpollReportsFailedSocketConnection(t *testing.T) {
	c, b := pollTestContext(t)
	fd := sysSocket(c, [6]uint64{1, 1, 0})

	// AF_UNIX sockaddr: u16 family, then a NUL-terminated path.
	sa := []byte{1, 0, '/', 'x', 0}
	if err := b.MemWrite(0x1100, sa); err != nil {
		t.Fatal(err)
	}
	if got := sysConnect(c, [6]uint64{uint64(fd), 0x1100, uint64(len(sa))}); got != -ENOENT {
		t.Fatalf("connect=%d want ENOENT", got)
	}
	if got := c.pollReadiness(int32(fd), pollIn|pollOut); got != pollErr {
		t.Fatalf("readiness=%#x want POLLERR", got)
	}
	if c.pollReadinessCanChange(int32(fd)) {
		t.Fatal("failed socket must not claim a changeable readiness")
	}
	// The wait must be skipped entirely: no PollWait call is made.
	calls := 0
	c.PollWait = func(time.Duration) int64 { calls++; return 0 }
	pollRow(b, 0x1000, int32(fd), pollOut)
	if got := sysPpoll(c, [6]uint64{0x1000, 1, 0x1800, 0, 0, 0}); got != 1 {
		t.Fatalf("ppoll=%d want 1", got)
	}
	if calls != 0 {
		t.Fatalf("PollWait called %d times, want 0", calls)
	}
}

// sendto/recvfrom surface the connection error rather than a fake success.
func TestFailedSocketIoReportsConnectionError(t *testing.T) {
	c, _ := pollTestContext(t)
	fd := sysSocket(c, [6]uint64{1, 1, 0})
	f := c.fdTable()[int32(fd)]
	f.socket.conn = connFailed
	f.socket.connErrno = ENOENT
	if got := sysSendto(c, [6]uint64{uint64(fd), 0x1000, 16, 0, 0, 0}); got != -ENOENT {
		t.Fatalf("sendto=%d want ENOENT", got)
	}
	if got := sysRecvfrom(c, [6]uint64{uint64(fd), 0x1000, 16, 0, 0, 0}); got != -ENOENT {
		t.Fatalf("recvfrom=%d want ENOENT", got)
	}
}
