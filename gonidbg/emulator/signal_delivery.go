package emulator

import "github.com/sisi0318/gonidbg/internal/emu"

// Reserve one raw rt_sigreturn trampoline per emulator. stubs retains its
// identity, but this address is removed from optimistic host-stub dispatch.
func (e *Emulator) ensureSignalDelivery() {
	if e.kctx == nil || e.be == nil {
		return
	}
	const key = "__guest_rt_sigreturn"
	for addr, name := range e.stubs {
		if name == key {
			e.kctx.SetSignalRestorer(addr)
			return
		}
	}
	addr := e.nextStub
	if addr == 0 {
		return
	}
	code := []byte{0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4} // mov x8,#139; svc #0
	if err := e.be.MemWrite(addr, code); err != nil {
		return
	}
	if err := e.be.FlushCache(); err != nil {
		return
	}
	e.nextStub += 8
	if e.stubs == nil {
		e.stubs = make(map[uint64]string)
	}
	e.stubs[addr] = key
	e.kctx.SetSignalRestorer(addr)
}

func (e *Emulator) deliverPendingSignal() {
	if e.kctx == nil {
		return
	}
	e.ensureSignalDelivery()
	if ret := e.kctx.DeliverPendingSignal(); ret < 0 {
		// Keep pending state intact. Never claim a failed frame ran a handler.
		threadTracef("signal delivery tid=%d error=%d\n", e.currentThreadID(), ret)
	}
}

func (e *Emulator) returnGuestSignal(b emu.Backend) {
	if ret := e.kctx.ReturnSignal(); ret < 0 {
		_ = b.RegWrite(emu.RegX0, uint64(ret))
		return
	}
	e.deliverPendingSignal()
}
