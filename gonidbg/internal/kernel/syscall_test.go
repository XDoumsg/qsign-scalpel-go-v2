package kernel

import (
	"testing"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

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

func TestSysMprotectRejectsRemovingExecFromModuleRegion(t *testing.T) {
	ctx := &Context{Mem: memory.NewSpace()}
	if err := ctx.Mem.Map(0x12000000, 0x2000, emu.ProtRead|emu.ProtExec, "libqsec.so"); err != nil {
		t.Fatal(err)
	}
	if got := sysMprotect(ctx, [6]uint64{0x12000000, 0x1000, emu.ProtRead}); got != -EINVAL {
		t.Fatalf("module mprotect without exec = %d", got)
	}
}
