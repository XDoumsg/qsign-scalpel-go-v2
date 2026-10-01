package emulator

import (
	"encoding/hex"
	"github.com/sisi0318/gonidbg/internal/emu"
)

// The guest bridge preserves x19-x22/LR on its own stack, obtains a snapshot
// through SVC, then calls callback(info, 32, data) via BLR. Nonzero callback
// returns terminate iteration unchanged. Guest stack state supports nesting
// and cooperative switching without host-side continuation state.
func (e *Emulator) makePHDRBridge() uint64 {
	// stp fp,lr,[sp,#-64]!; save x19-x22; mov fp,sp; save callback/data;
	// svc; save snapshot/count; loop BLR callback; restore; ret.
	code, _ := hex.DecodeString("fd7bbca9f35301a9f55b02a9fd030091f30300aaf40301aa010000d4e00703a9f50300aaf60301aa360100b4e00315aa010480d2e20314aa60023fd6a0000035b5820091d60600f121ffff5400008052e10b43a9010000d4f55b42a9f35341a9fd7bc4a8c0035fd6")
	addr := e.nextStub
	e.nextStub += uint64(len(code))
	_ = e.be.MemWrite(addr, code)
	e.hostImpl[addr+24] = hostPHDRSnapshot
	e.hostImpl[addr+84] = hostPHDRRelease
	return addr
}

// x0 is the callback result and must survive cleanup unchanged.
func hostPHDRRelease(e *Emulator, b emu.Backend) {
	ptr, _ := b.RegRead(emu.RegX1)
	e.releasePHDRSnapshot(b, ptr, 0)
}

// A nonzero size restricts error cleanup to the mapping originally allocated.
// Keep the memory ledger intact if the backend cannot unmap it.
func (e *Emulator) releasePHDRSnapshot(b emu.Backend, ptr, size uint64) bool {
	if r, ok := e.mem.Find(ptr); ok && r.Addr == ptr && r.Desc == "phdr-snapshot" && (size == 0 || size == r.Size) {
		if err := b.MemUnmap(r.Addr, r.Size); err == nil {
			e.mem.Munmap(r.Addr, r.Size)
			delete(e.phdrCallSnapshots, ptr)
			if e.curFiber != nil {
				delete(e.curFiber.phdrSnapshots, ptr)
			}
			// Release may be retried after the owning fiber stopped running.
			for _, f := range e.fibers {
				delete(f.phdrSnapshots, ptr)
			}
			return true
		}
	}
	return false
}

func hostPHDRSnapshot(e *Emulator, b emu.Backend) {
	var data []byte
	for _, m := range e.modules {
		if info, ok := e.programHeaderInfo(m); ok {
			data = append(data, info...)
		}
	}
	ptr := uint64(0)
	if len(data) > 0 {
		size := pageUp(uint64(len(data)))
		var err error
		ptr, err = e.mem.MmapChecked(size, emu.ProtRead|emu.ProtWrite, "phdr-snapshot")
		if err != nil {
			ptr = 0
			data = nil
		} else if err := b.MemMap(ptr, size, emu.ProtRead|emu.ProtWrite); err != nil {
			e.mem.Munmap(ptr, size)
			ptr = 0
			data = nil
		} else {
			if e.curFiber != nil {
				if e.curFiber.phdrSnapshots == nil {
					e.curFiber.phdrSnapshots = make(map[uint64]uint64)
				}
				e.curFiber.phdrSnapshots[ptr] = size
			} else if e.phdrCallSnapshots != nil {
				e.phdrCallSnapshots[ptr] = size
			}
			if err := b.MemWrite(ptr, data); err != nil {
				e.releasePHDRSnapshot(b, ptr, size)
				ptr = 0
				data = nil
			}
		}
	}
	_ = b.RegWrite(emu.RegX0, ptr)
	_ = b.RegWrite(emu.RegX1, uint64(len(data)/32))
}
