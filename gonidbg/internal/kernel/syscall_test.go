package kernel

import (
	"os"
	"syscall"
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

type testBackend struct {
	mem    map[uint64]byte
	maps   []memoryCall
	unmaps []memoryCall
}

type memoryCall struct {
	addr uint64
	size uint64
}

func newTestBackend() *testBackend { return &testBackend{mem: map[uint64]byte{}} }

func (b *testBackend) MemMap(addr, size uint64, _ int) error {
	b.maps = append(b.maps, memoryCall{addr: addr, size: size})
	return nil
}
func (b *testBackend) MemUnmap(addr, size uint64) error {
	b.unmaps = append(b.unmaps, memoryCall{addr: addr, size: size})
	return nil
}
func (b *testBackend) MemProtect(uint64, uint64, int) error    { return nil }
func (b *testBackend) RegRead(emu.Reg) (uint64, error)         { return 0, nil }
func (b *testBackend) RegWrite(emu.Reg, uint64) error          { return nil }
func (b *testBackend) ReadGPRegs() ([34]uint64, error)         { return [34]uint64{}, nil }
func (b *testBackend) Start(uint64, uint64) error              { return nil }
func (b *testBackend) StartCount(uint64, uint64, uint64) error { return nil }
func (b *testBackend) Stop() error                             { return nil }
func (b *testBackend) SaveContext() (emu.CPUContext, error)    { return nil, nil }
func (b *testBackend) RestoreContext(emu.CPUContext) error     { return nil }
func (b *testBackend) FlushCache() error                       { return nil }
func (b *testBackend) Close() error                            { return nil }
func (b *testBackend) HookCode(uint64, uint64, emu.CodeHookFunc) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testBackend) HookInterrupt(emu.InterruptHookFunc) (emu.HookHandle, error) {
	return nil, nil
}
func (b *testBackend) HookMemInvalid(func(emu.Backend, int, uint64, int, int64) bool) (emu.HookHandle, error) {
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

func TestSysMadviseValidatesAdviceAndAlignment(t *testing.T) {
	ctx := &Context{Mem: memory.NewSpace()}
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
