package emulator

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
)

func (e *Emulator) NearestSym(addr uint64) string {
	for _, m := range e.modules {
		if addr < m.Base || addr >= m.Base+m.Img.LoadSpan {
			continue
		}
		rel := addr - m.Base
		bestName, bestOff := "", uint64(0)
		for n, off := range m.Img.Exports {
			if off <= rel && off >= bestOff {
				bestName, bestOff = n, off
			}
		}
		if bestName == "" {
			return fmt.Sprintf("%s+0x%x", m.Name, rel)
		}
		return fmt.Sprintf("%s!%s+0x%x", m.Name, bestName, rel-bestOff)
	}
	return fmt.Sprintf("0x%x", addr)
}

func (e *Emulator) RunInit(m *Module) error {
	if m.Img.Init != 0 {
		if _, err := e.CallFunc(m.Base + m.Img.Init); err != nil {
			return fmt.Errorf("%s DT_INIT: %w", m.Name, err)
		}
	}
	ptrs, err := e.InitArrayPtrs(m)
	if err != nil {
		return err
	}
	for i, addr := range ptrs {
		if _, err := e.CallFunc(addr); err != nil {
			return fmt.Errorf("%s init_array[%d] @0x%x: %w", m.Name, i, addr, err)
		}
	}
	return nil
}

func putU64(be emu.Backend, addr, val uint64) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], val)
	return be.MemWrite(addr, b[:])
}

func (e *Emulator) InitArrayPtrs(m *Module) ([]uint64, error) {
	var ptrs []uint64
	for i := 0; i < m.Img.InitArrayLen; i++ {
		b, err := e.be.MemRead(m.Base+m.Img.InitArrayAddr+uint64(i)*8, 8)
		if err != nil {
			return nil, err
		}
		ptrs = append(ptrs, binary.LittleEndian.Uint64(b))
	}
	return ptrs, nil
}

func (e *Emulator) Close() error {
	if e.kctx != nil {
		e.kctx.ReleaseSignalFrames()
	}
	for _, f := range e.fibers {
		if f.ctx != nil {
			_ = f.ctx.Free()
			f.ctx = nil
		}
	}
	if e.be != nil {
		err := e.be.Close()
		e.be = nil
		return err
	}
	return nil
}

func pageDown(x uint64) uint64 { return x &^ (memory.PageSize - 1) }

func pageUp(x uint64) uint64 { return (x + memory.PageSize - 1) &^ (memory.PageSize - 1) }

func protOfELF(flags elf.ProgFlag) int {
	prot := 0
	if flags&elf.PF_R != 0 {
		prot |= emu.ProtRead
	}
	if flags&elf.PF_W != 0 {
		prot |= emu.ProtWrite
	}
	if flags&elf.PF_X != 0 {
		prot |= emu.ProtExec
	}
	return prot
}
