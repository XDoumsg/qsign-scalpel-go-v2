package kernel

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

type testBackend struct {
	mem    map[uint64]byte
	regs   map[emu.Reg]uint64
	maps   []memoryCall
	unmaps []memoryCall
}

type memoryCall struct {
	addr uint64
	size uint64
}

func newTestBackend() *testBackend {
	return &testBackend{mem: map[uint64]byte{}, regs: map[emu.Reg]uint64{}}
}

func (b *testBackend) MemMap(addr, size uint64, _ int) error {
	b.maps = append(b.maps, memoryCall{addr: addr, size: size})
	return nil
}
func (b *testBackend) MemUnmap(addr, size uint64) error {
	b.unmaps = append(b.unmaps, memoryCall{addr: addr, size: size})
	return nil
}
func (b *testBackend) MemProtect(uint64, uint64, int) error     { return nil }
func (b *testBackend) RegRead(reg emu.Reg) (uint64, error)      { return b.regs[reg], nil }
func (b *testBackend) RegWrite(reg emu.Reg, value uint64) error { b.regs[reg] = value; return nil }
func (b *testBackend) ReadGPRegs() ([34]uint64, error)          { return [34]uint64{}, nil }
func (b *testBackend) Start(uint64, uint64) error               { return nil }
func (b *testBackend) StartCount(uint64, uint64, uint64) error  { return nil }
func (b *testBackend) Stop() error                              { return nil }
func (b *testBackend) SaveContext() (emu.CPUContext, error)     { return nil, nil }
func (b *testBackend) RestoreContext(emu.CPUContext) error      { return nil }
func (b *testBackend) FlushCache() error                        { return nil }
func (b *testBackend) Close() error                             { return nil }
func (b *testBackend) HookCode(uint64, uint64, emu.CodeHookFunc) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testBackend) HookInterrupt(emu.InterruptHookFunc) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testBackend) HookMemInvalid(func(emu.Backend, int, uint64, int, int64) bool) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testBackend) HookMemWrite(uint64, uint64, func(emu.Backend, uint64, int, int64)) (emu.HookHandle, error) {
	return nil, nil
}

func (b *testBackend) MemWrite(addr uint64, data []byte) error {
	for i, v := range data {
		b.mem[addr+uint64(i)] = v
	}
	return nil
}

func (b *testBackend) MemRead(addr, size uint64) ([]byte, error) {
	out := make([]byte, size)
	for i := range out {
		out[i] = b.mem[addr+uint64(i)]
	}
	return out, nil
}

func writeCString(t *testing.T, b *testBackend, addr uint64, s string) {
	t.Helper()
	if err := b.MemWrite(addr, append([]byte(s), 0)); err != nil {
		t.Fatal(err)
	}
}

func TestDispatchReportsMissingSyscallAndReturnsENOSYS(t *testing.T) {
	be := newTestBackend()
	be.regs[emu.RegX8] = 0xffff
	be.regs[emu.RegX0] = 0x40000000
	be.regs[emu.RegX1] = 0x1000
	be.regs[emu.RegX2] = 0x50000000
	be.regs[emu.RegPC] = 0x1306aabc
	be.regs[emu.RegLR] = 0x18398d48
	var stderr bytes.Buffer
	ctx := &Context{B: be, ErrorWriter: &stderr}

	ctx.Dispatch()

	if got := int64(be.regs[emu.RegX0]); got != -ENOSYS {
		t.Fatalf("return = %d, want %d", got, -ENOSYS)
	}
	message := stderr.String()
	for _, want := range []string{"ERROR unimplemented", "nr=65535", "name=sys_65535", "pc=0x1306aabc", "lr=0x18398d48"} {
		if !strings.Contains(message, want) {
			t.Fatalf("error %q does not contain %q", message, want)
		}
	}
}

func TestSysPipe2ReadvAndGetrusage(t *testing.T) {
	be := newTestBackend()
	ctx := &Context{B: be, Epoch: 1, Mem: memory.NewSpace()}
	ctx.Mem.Map(0x8000, 4096, 3, "mmap")
	ctx.Mem.Map(0x4000, 0x4000, 3, "pipe buffers")
	pipefd := uint64(0x4000)
	if got := sysPipe2(ctx, [6]uint64{pipefd}); got != 0 {
		t.Fatalf("pipe2 = %d", got)
	}
	fds, err := be.MemRead(pipefd, 8)
	if err != nil {
		t.Fatal(err)
	}
	readFd := int32(binary.LittleEndian.Uint32(fds[0:4]))
	writeFd := int32(binary.LittleEndian.Uint32(fds[4:8]))
	if readFd == writeFd || ctx.files[readFd] == nil || ctx.files[writeFd] == nil {
		t.Fatalf("fds = %d %d", readFd, writeFd)
	}
	src := uint64(0x5000)
	if err := be.MemWrite(src, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if got := sysWrite(ctx, [6]uint64{uint64(writeFd), src, 3}); got != 3 {
		t.Fatalf("pipe write = %d", got)
	}
	dst := uint64(0x6000)
	iov := uint64(0x7000)
	var ent [16]byte
	binary.LittleEndian.PutUint64(ent[0:], dst)
	binary.LittleEndian.PutUint64(ent[8:], 8)
	if err := be.MemWrite(iov, ent[:]); err != nil {
		t.Fatal(err)
	}
	if got := sysReadv(ctx, [6]uint64{uint64(readFd), iov, 1}); got != 3 {
		t.Fatalf("readv = %d", got)
	}
	got, err := be.MemRead(dst, 3)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "abc" {
		t.Fatalf("pipe data = %q", got)
	}
	usage := uint64(0x8000)
	if got := sysGetrusage(ctx, [6]uint64{0, usage}); got != 0 {
		t.Fatalf("getrusage = %d", got)
	}
	buf, err := be.MemRead(usage, 16)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(buf[0:]) != 0 {
		t.Fatalf("ru_utime sec = %d", binary.LittleEndian.Uint64(buf[0:]))
	}
}

func TestSysMadviseValidatesAdviceAndAlignment(t *testing.T) {
	ctx := &Context{Mem: memory.NewSpace()}
	ctx.Mem.Map(0x40000000, 0x1000, 0, "mmap")
	if got := sysMadvise(ctx, [6]uint64{0x40000000, 0x1000, 0}); got != 0 {
		t.Fatalf("aligned valid madvise = %d", got)
	}
	if got := sysMadvise(ctx, [6]uint64{0x40000001, 0x1000, 0}); got != -EINVAL {
		t.Fatalf("unaligned madvise = %d", got)
	}
	if got := sysMadvise(ctx, [6]uint64{0x40000000, 0x1000, 6}); got != -EINVAL {
		t.Fatalf("unsupported madvise = %d", got)
	}
}

func TestSysMmapRejectsNonPrivateAndUnalignedOffset(t *testing.T) {
	ctx := &Context{Mem: memory.NewSpace()}
	if got := sysMmap(ctx, [6]uint64{0, 0x1000, emu.ProtRead, 0, ^uint64(0), 0}); got != -EINVAL {
		t.Fatalf("non-private mmap = %d", got)
	}
	if got := sysMmap(ctx, [6]uint64{0, 0x1000, emu.ProtRead, mapPrivate, ^uint64(0), 1}); got != -EINVAL {
		t.Fatalf("unaligned offset mmap = %d", got)
	}
}

func TestSysBrkUnmapsPagesWhenShrinking(t *testing.T) {
	be := newTestBackend()
	ctx := &Context{B: be}
	if got := sysBrk(ctx, [6]uint64{BrkBase + 0x3000}); got != BrkBase+0x3000 {
		t.Fatalf("grow brk = 0x%x", got)
	}
	if len(be.maps) != 1 || be.maps[0].addr != BrkBase || be.maps[0].size != 0x3000 {
		t.Fatalf("maps = %+v", be.maps)
	}
	if got := sysBrk(ctx, [6]uint64{BrkBase + 0x1000}); got != BrkBase+0x1000 {
		t.Fatalf("shrink brk = 0x%x", got)
	}
	if len(be.unmaps) != 1 || be.unmaps[0].addr != BrkBase+0x1000 || be.unmaps[0].size != 0x2000 {
		t.Fatalf("unmaps = %+v", be.unmaps)
	}
}

func TestSysMprotectRejectsRemovingExecFromModuleRegion(t *testing.T) {
	ctx := &Context{Mem: memory.NewSpace()}
	if err := ctx.Mem.Map(0x12000000, 0x2000, emu.ProtRead|emu.ProtExec, "libqsec.so"); err != nil {
		t.Fatal(err)
	}
	if got := sysMprotect(ctx, [6]uint64{0x12000000, 0x1000, emu.ProtRead}); got != -EINVAL {
		t.Fatalf("module mprotect without exec = %d", got)
	}
}

func TestSysGetuidUsesConfiguredRuntimeUID(t *testing.T) {
	if got := table[SYS_getuid](&Context{}, [6]uint64{}); got != 10000 {
		t.Fatalf("default getuid = %d", got)
	}
	ctx := &Context{UID: 10198}
	if got := table[SYS_getuid](ctx, [6]uint64{}); got != 10198 {
		t.Fatalf("getuid = %d", got)
	}
	if got := table[SYS_geteuid](ctx, [6]uint64{}); got != 10198 {
		t.Fatalf("geteuid = %d", got)
	}
}

func TestWritableOpenSeedsOverlayFromVFSUntilTruncated(t *testing.T) {
	be := newTestBackend()
	pathAddr := uint64(0x1000)
	writeCString(t, be, pathAddr, "/sdcard/Android/.android_lq")

	v := vfs.New(t.TempDir(), 1234, 2032, "proc")
	v.SetFallback(func(guest string) ([]byte, bool, error) {
		if guest == "/sdcard/Android/.android_lq" {
			return []byte("seed-data"), true, nil
		}
		return nil, false, nil
	})
	ctx := &Context{B: be, Mem: memory.NewSpace(), VFS: v}
	if err := ctx.Mem.Map(0x2000, 4096, emu.ProtRead|emu.ProtWrite, "read-buffer"); err != nil {
		t.Fatal(err)
	}
	fd := sysOpenat(ctx, [6]uint64{^uint64(99), pathAddr, oRDWR, 0o660})
	if fd < 0 {
		t.Fatalf("open = %d", fd)
	}
	buf := uint64(0x2000)
	if got := sysRead(ctx, [6]uint64{uint64(fd), buf, 32}); got != int64(len("seed-data")) {
		t.Fatalf("read seeded overlay = %d", got)
	}
	data, _ := be.MemRead(buf, uint64(len("seed-data")))
	if string(data) != "seed-data" {
		t.Fatalf("seeded data = %q", data)
	}

	fd = sysOpenat(ctx, [6]uint64{^uint64(99), pathAddr, oRDWR | oTRUNC, 0o660})
	if fd < 0 {
		t.Fatalf("open trunc = %d", fd)
	}
	if got := sysRead(ctx, [6]uint64{uint64(fd), buf, 32}); got != 0 {
		t.Fatalf("read truncated overlay = %d", got)
	}
}

func TestStatSyscallsReturnResolverErrno(t *testing.T) {
	be := newTestBackend()
	pathAddr := uint64(0x1000)
	writeCString(t, be, pathAddr, "/data/user/999")

	v := vfs.New(t.TempDir(), 1234, 2032, "proc")
	v.SetFallback(func(guest string) ([]byte, bool, error) {
		if guest == "/data/user/999" {
			return nil, true, &os.PathError{Op: "open", Path: guest, Err: syscall.EACCES}
		}
		return nil, false, nil
	})
	ctx := &Context{B: be, Mem: memory.NewSpace(), VFS: v}
	if got := sysNewfstatat(ctx, [6]uint64{^uint64(99), pathAddr, 0x2000, 0}); got != -13 {
		t.Fatalf("newfstatat = %d, want -13", got)
	}
	if got := sysStatx(ctx, [6]uint64{^uint64(99), pathAddr, 0, 0, 0x3000}); got != -13 {
		t.Fatalf("statx = %d, want -13", got)
	}
}
