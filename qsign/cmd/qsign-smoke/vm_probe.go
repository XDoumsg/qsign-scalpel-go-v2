package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/sisi0318/gonidbg/emulator"
	"os"
	"qsign/internal/runtime"
	"strconv"
	"strings"
)

func installVMProbe(rt *runtime.QSecRuntime) (func(), error) {
	path := strings.TrimSpace(os.Getenv("QSIGN_VM_PROBE"))
	if path == "" || rt == nil || rt.Emu == nil || rt.Module == nil {
		return func() {}, nil
	}
	offsetText := strings.TrimSpace(os.Getenv("QSIGN_VM_PROBE_OFFSETS"))
	if offsetText == "" {
		offsetText = "0xb971c,0xb4860,0xbd888,0xb9984,0xd4f88,0xb88f0,0xb9d68,0xdb9a8,0xb4fd8,0xb86a0,0xd3a28,0xb944c"
	}
	limit := uint64(2000)
	var err error
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_PROBE_LIMIT")); text != "" {
		limit, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_PROBE_LIMIT=%q: %w", text, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(f)
	var stops []func()
	var count uint64
	var muted bool
	installOne := func(label string, addr uint64) error {
		stop, err := rt.Emu.HookAddr(addr, func(h *emulator.Hook) {
			if muted {
				return
			}
			count++
			regs := map[string]string{}
			for _, reg := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 28, 29, 30} {
				name := fmt.Sprintf("x%d", reg)
				regs[name] = hex64(h.Reg(reg))
				if reg <= 15 {
					regs[fmt.Sprintf("w%d", reg)] = hex32(uint32(h.Reg(reg)))
				}
			}
			ctxHits := probeCandidateContexts(h)
			rec := vmProbeRecord{
				Seq:     count,
				Offset:  label,
				PC:      hex64(h.PC()),
				Regs:    regs,
				CtxHits: ctxHits,
			}
			if len(rec.CtxHits) == 0 {
				rec.CtxHits = nil
			}
			_ = enc.Encode(rec)
			if limit > 0 && count >= limit {
				muted = true
			}
		})
		if err != nil {
			return err
		}
		stops = append(stops, stop)
		return nil
	}
	for _, part := range strings.Split(offsetText, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		off, err := strconv.ParseUint(strings.TrimPrefix(part, "0x"), 16, 64)
		if err != nil {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			_ = f.Close()
			return nil, fmt.Errorf("parse QSIGN_VM_PROBE_OFFSETS=%q: %w", part, err)
		}
		if err := installOne(fmt.Sprintf("0x%x", off), rt.Module.Base+off); err != nil {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			_ = f.Close()
			return nil, err
		}
	}
	absText := strings.TrimSpace(os.Getenv("QSIGN_VM_PROBE_ABS"))
	for _, part := range strings.Split(absText, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, err := strconv.ParseUint(strings.TrimPrefix(part, "0x"), 16, 64)
		if err != nil {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			_ = f.Close()
			return nil, fmt.Errorf("parse QSIGN_VM_PROBE_ABS=%q: %w", part, err)
		}
		if err := installOne("abs:"+hex64(addr), addr); err != nil {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			_ = f.Close()
			return nil, err
		}
	}
	return func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
		_ = f.Close()
	}, nil
}

func probeCandidateContexts(h *emulator.Hook) map[string]string {
	out := map[string]string{}
	for _, reg := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 28} {
		base := h.Reg(reg)
		if base < 0x10000 {
			continue
		}
		for _, off := range []uint64{0x190, 0x198, 0x300, 0x308, 0x484, 0x488, 0x490, 0x638, 0x6e8, 0x6f0, 0x820, 0x890} {
			v, err := h.Emu().ReadU64(base + off)
			if err != nil || v < 0x10000 {
				continue
			}
			if (v >= 0x20000000 && v < 0x20400000) || (v >= 0x10000000 && v < 0x18000000) {
				out[fmt.Sprintf("x%d+0x%x", reg, off)] = hex64(v)
			}
		}
	}
	return out
}

func nextVMEventSeq() uint64 {
	vmEventSeq++
	return vmEventSeq
}

func installVMTrace(rt *runtime.QSecRuntime) (func(), error) {
	path := strings.TrimSpace(os.Getenv("QSIGN_VM_TRACE"))
	if path == "" || rt == nil || rt.Emu == nil || rt.Module == nil {
		return func() {}, nil
	}
	targetText := strings.TrimSpace(os.Getenv("QSIGN_VM_TRACE_OFFSET"))
	if targetText == "" {
		targetText = "0x9ba6a4"
	}
	targetOff, err := strconv.ParseUint(strings.TrimPrefix(targetText, "0x"), 16, 64)
	if err != nil {
		return nil, fmt.Errorf("parse QSIGN_VM_TRACE_OFFSET=%q: %w", targetText, err)
	}
	limit := uint64(50000)
	if limitText := strings.TrimSpace(os.Getenv("QSIGN_VM_TRACE_LIMIT")); limitText != "" {
		limit, err = strconv.ParseUint(limitText, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_TRACE_LIMIT=%q: %w", limitText, err)
		}
	}
	memWindow := uint64(32)
	if windowText := strings.TrimSpace(os.Getenv("QSIGN_VM_TRACE_MEM_WINDOW")); windowText != "" {
		memWindow, err = strconv.ParseUint(windowText, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_TRACE_MEM_WINDOW=%q: %w", windowText, err)
		}
	}
	derefWindow := uint64(0)
	if windowText := strings.TrimSpace(os.Getenv("QSIGN_VM_TRACE_DEREF_WINDOW")); windowText != "" {
		derefWindow, err = strconv.ParseUint(windowText, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_TRACE_DEREF_WINDOW=%q: %w", windowText, err)
		}
	}
	skipStates := map[uint32]bool{}
	if skipText := strings.TrimSpace(os.Getenv("QSIGN_VM_TRACE_SKIP")); skipText != "" {
		for _, part := range strings.Split(skipText, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			value, err := strconv.ParseUint(strings.TrimPrefix(part, "0x"), 16, 32)
			if err != nil {
				return nil, fmt.Errorf("parse QSIGN_VM_TRACE_SKIP=%q: %w", part, err)
			}
			skipStates[uint32(value)] = true
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(f)
	ctxOffsets := []uint64{
		0x0, 0x8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38,
		0x190, 0x198, 0x1a0,
		0x300, 0x308, 0x310,
		0x484, 0x488, 0x490,
		0x638, 0x640, 0x648, 0x650, 0x658, 0x660, 0x668, 0x670,
		0x6d0, 0x6d8, 0x6e0, 0x6e8, 0x6f0, 0x6f8,
		0x820, 0x830, 0x850, 0x870, 0x890, 0x970,
	}
	var count uint64
	var muted bool
	prev := map[string]string{}
	addr := rt.Module.Base + targetOff
	stop, err := rt.Emu.HookAddr(addr, func(h *emulator.Hook) {
		if muted {
			return
		}
		x19 := h.Reg(19)
		current := uint32(h.Reg(13))
		if skipStates[current] {
			return
		}
		count++
		regs := map[string]string{
			"w8":  hex32(uint32(h.Reg(8))),
			"w9":  hex32(uint32(h.Reg(9))),
			"w10": hex32(uint32(h.Reg(10))),
			"w11": hex32(uint32(h.Reg(11))),
			"w12": hex32(uint32(h.Reg(12))),
			"w13": hex32(current),
			"w14": hex32(uint32(h.Reg(14))),
			"w15": hex32(uint32(h.Reg(15))),
			"x17": hex64(h.Reg(17)),
			"x19": hex64(x19),
			"x24": hex64(h.Reg(24)),
			"x28": hex64(h.Reg(28)),
		}
		ctx := map[string]string{}
		for _, off := range ctxOffsets {
			key := fmt.Sprintf("0x%x", off)
			if v, err := h.Emu().ReadU64(x19 + off); err == nil {
				ctx[key] = hex64(v)
			}
		}
		derived := map[string]string{}
		if raw484, ok := readCtxU64(h.Emu(), x19, 0x484); ok {
			derived["ctx484_lo32"] = hex32(uint32(raw484))
			derived["ctx484_hi32"] = hex32(uint32(raw484 >> 32))
		}
		mem := map[string]string{}
		ctx488Ptr, hasCtx488Ptr := readCtxU64(h.Emu(), x19, 0x488)
		if hasCtx488Ptr {
			derived["ctx488_ptr"] = hex64(ctx488Ptr)
		}
		ctx190Ptr, hasCtx190Ptr := readCtxU64(h.Emu(), x19, 0x190)
		if hasCtx190Ptr {
			derived["ctx190_ptr"] = hex64(ctx190Ptr)
		}
		if memWindow > 0 {
			if ptr, ok := ctx488Ptr, hasCtx488Ptr; ok {
				if data, err := h.Emu().ReadBytes(ptr, memWindow); err == nil {
					mem["ctx488"] = hex.EncodeToString(data)
					if derefWindow > 0 {
						dumpRecordRefs(h.Emu(), mem, "ctx488", data, derefWindow)
					}
				}
				if ptr >= 16 {
					if data, err := h.Emu().ReadBytes(ptr-16, memWindow); err == nil {
						mem["ctx488_minus_16"] = hex.EncodeToString(data)
					}
				}
			}
			if ptr, ok := ctx190Ptr, hasCtx190Ptr; ok {
				if data, err := h.Emu().ReadBytes(ptr, memWindow); err == nil {
					mem["ctx190"] = hex.EncodeToString(data)
				}
				if ptr >= 16 {
					if data, err := h.Emu().ReadBytes(ptr-16, memWindow); err == nil {
						mem["ctx190_minus_16"] = hex.EncodeToString(data)
					}
				}
			}
		}
		diff := map[string][2]string{}
		for key, value := range ctx {
			if old, ok := prev[key]; ok && old != value {
				diff[key] = [2]string{old, value}
			}
		}
		rec := vmTraceRecord{
			Seq:     count,
			Event:   nextVMEventSeq(),
			Offset:  fmt.Sprintf("0x%x", targetOff),
			PC:      hex64(h.PC()),
			Current: regs["w13"],
			Next:    regs["w14"],
			X19:     hex64(x19),
			Regs:    regs,
			Ctx:     ctx,
			Derived: derived,
			Mem:     mem,
			Diff:    diff,
		}
		if len(rec.Diff) == 0 {
			rec.Diff = nil
		}
		if len(rec.Derived) == 0 {
			rec.Derived = nil
		}
		if len(rec.Mem) == 0 {
			rec.Mem = nil
		}
		_ = enc.Encode(rec)
		prev = ctx
		if limit > 0 && count >= limit {
			muted = true
		}
	})
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		stop()
		_ = f.Close()
	}, nil
}

func installVMRecordTrace(rt *runtime.QSecRuntime) (func(), error) {
	path := strings.TrimSpace(os.Getenv("QSIGN_VM_RECORD_TRACE"))
	if path == "" || rt == nil || rt.Emu == nil {
		return func() {}, nil
	}
	start := uint64(0x20000000)
	var err error
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_RECORD_TRACE_START")); text != "" {
		start, err = strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_RECORD_TRACE_START=%q: %w", text, err)
		}
	}
	end := uint64(0x20400000)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_RECORD_TRACE_END")); text != "" {
		end, err = strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_RECORD_TRACE_END=%q: %w", text, err)
		}
	}
	limit := uint64(200000)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_RECORD_TRACE_LIMIT")); text != "" {
		limit, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_RECORD_TRACE_LIMIT=%q: %w", text, err)
		}
	}
	withRegs := strings.EqualFold(strings.TrimSpace(os.Getenv("QSIGN_VM_RECORD_TRACE_REGS")), "true")
	derefWindow := uint64(0)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_RECORD_TRACE_DEREF_WINDOW")); text != "" {
		derefWindow, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_RECORD_TRACE_DEREF_WINDOW=%q: %w", text, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(f)
	seen := map[string]string{}
	var seq uint64
	var muted bool
	stop, err := rt.Emu.HookMemWrite(start, end, func(h *emulator.Hook, addr uint64, size int, value int64) {
		if muted {
			return
		}
		base := addr &^ 0xf
		data, err := h.Emu().ReadBytes(base, 0x80)
		if err != nil {
			return
		}
		applyPendingMemWrite(data, addr-base, size, value)
		if !looksLikeVMRecord(data) {
			return
		}
		raw := hex.EncodeToString(data)
		key := fmt.Sprintf("%x", base)
		if seen[key] == raw {
			return
		}
		seen[key] = raw
		seq++
		rec := vmRecordWrite{
			Seq:     seq,
			Event:   nextVMEventSeq(),
			Addr:    hex64(addr),
			Base:    hex64(base),
			Size:    size,
			Value:   hex64(uint64(value)),
			PC:      hex64(h.PC()),
			Handler: hex64(binary.LittleEndian.Uint64(data[:8])),
			Type:    hex32(binary.LittleEndian.Uint32(data[8:12])),
			Raw:     raw,
		}
		if withRegs {
			rec.Regs = map[string]string{}
			for _, reg := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 28, 29, 30} {
				rec.Regs[fmt.Sprintf("x%d", reg)] = hex64(h.Reg(reg))
				if reg <= 15 {
					rec.Regs[fmt.Sprintf("w%d", reg)] = hex32(uint32(h.Reg(reg)))
				}
			}
			rec.CtxHits = probeCandidateContexts(h)
			if len(rec.CtxHits) == 0 {
				rec.CtxHits = nil
			}
		}
		if derefWindow > 0 {
			rec.Deref = derefRecordFields(h.Emu(), data, derefWindow)
			if len(rec.Deref) == 0 {
				rec.Deref = nil
			}
		}
		_ = enc.Encode(rec)
		if limit > 0 && seq >= limit {
			muted = true
		}
	})
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		stop()
		_ = f.Close()
	}, nil
}
