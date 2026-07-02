package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/sisi0318/gonidbg/emulator"
	"os"
	"path/filepath"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/runtime"
	"qsign/internal/sign"
	"strconv"
	"strings"
)

func installVMWatchTrace(rt *runtime.QSecRuntime) (func(), error) {
	path := strings.TrimSpace(os.Getenv("QSIGN_VM_WATCH_TRACE"))
	addrText := strings.TrimSpace(os.Getenv("QSIGN_VM_WATCH_ADDRS"))
	if path == "" || addrText == "" || rt == nil || rt.Emu == nil {
		return func() {}, nil
	}
	var err error
	margin := uint64(0x100)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_WATCH_RANGE")); text != "" {
		margin, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_WATCH_RANGE=%q: %w", text, err)
		}
	}
	window := uint64(0x100)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_WATCH_WINDOW")); text != "" {
		window, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_WATCH_WINDOW=%q: %w", text, err)
		}
	}
	limit := uint64(20000)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_WATCH_LIMIT")); text != "" {
		limit, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_WATCH_LIMIT=%q: %w", text, err)
		}
	}
	ranges, err := parseVMWatchRanges(addrText, margin)
	if err != nil {
		return nil, err
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(f)
	var stops []func()
	var seq uint64
	var muted bool
	for _, wr := range ranges {
		watch := wr
		stop, err := rt.Emu.HookMemWrite(watch.start, watch.end, func(h *emulator.Hook, addr uint64, size int, value int64) {
			if muted {
				return
			}
			seq++
			before, _ := readWatchWindow(h.Emu(), watch.start, window)
			after := before
			if len(after) > 0 {
				applyPendingMemWrite(after, addr-watch.start, size, value)
			}
			rec := vmWatchTraceRecord{
				Seq:     seq,
				Event:   nextVMEventSeq(),
				Addr:    hex64(addr),
				Size:    size,
				Value:   hex64(uint64(value)),
				PC:      hex64(h.PC()),
				Watch:   watch.name,
				Range:   [2]string{hex64(watch.start), hex64(watch.end)},
				Before:  hex.EncodeToString(before),
				After:   hex.EncodeToString(after),
				Overlap: hex64(overlapOffset(addr, watch.start)),
				BaseOff: hex64(overlapOffset(watch.base, watch.start)),
			}
			rec.Regs = map[string]string{}
			for _, reg := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20, 21, 22, 23, 24, 28, 29, 30} {
				rec.Regs[fmt.Sprintf("x%d", reg)] = hex64(h.Reg(reg))
				if reg <= 15 {
					rec.Regs[fmt.Sprintf("w%d", reg)] = hex32(uint32(h.Reg(reg)))
				}
			}
			_ = enc.Encode(rec)
			if limit > 0 && seq >= limit {
				muted = true
			}
		})
		if err != nil {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			_ = f.Close()
			return nil, err
		}
		stops = append(stops, stop)
	}
	return func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
		_ = f.Close()
	}, nil
}

func parseVMWatchRanges(text string, margin uint64) ([]vmWatchRange, error) {
	var ranges []vmWatchRange
	seen := map[uint64]bool{}
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, err := strconv.ParseUint(strings.TrimPrefix(part, "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_WATCH_ADDRS=%q: %w", part, err)
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		start := addr
		if start > margin {
			start -= margin
		}
		end := addr + margin
		if end < addr {
			end = addr
		}
		ranges = append(ranges, vmWatchRange{name: hex64(addr), base: addr, start: start, end: end})
	}
	return ranges, nil
}

func readWatchWindow(emu *emulator.Emulator, addr, window uint64) ([]byte, error) {
	if window == 0 {
		return nil, nil
	}
	data, err := emu.ReadBytes(addr, window)
	if err == nil {
		return data, nil
	}
	return nil, err
}

func overlapOffset(addr, base uint64) uint64 {
	if addr >= base {
		return addr - base
	}
	return 0
}

func applyPendingMemWrite(data []byte, off uint64, size int, value int64) {
	if size <= 0 || off >= uint64(len(data)) {
		return
	}
	n := size
	if n > 8 {
		n = 8
	}
	if int(off)+n > len(data) {
		n = len(data) - int(off)
	}
	v := uint64(value)
	for i := 0; i < n; i++ {
		data[int(off)+i] = byte(v >> (8 * i))
	}
}

func looksLikeVMRecord(data []byte) bool {
	if len(data) < 0x20 {
		return false
	}
	handler := binary.LittleEndian.Uint64(data[:8])
	tag := binary.LittleEndian.Uint32(data[8:12])
	switch tag {
	case 0x00, 0x02, 0x03, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f:
	default:
		return false
	}
	if handler == 0 {
		return false
	}
	lo := uint32(handler)
	return (lo >= 0x10000000 && lo <= 0x1fffffff) || (lo >= 0x20000000 && lo <= 0x30000000)
}

func derefRecordFields(emu *emulator.Emulator, data []byte, window uint64) map[string]string {
	out := map[string]string{}
	if len(data) < 0x20 || window == 0 {
		return out
	}
	for _, field := range []struct {
		name string
		off  int
	}{
		{"a", 12},
		{"b", 16},
		{"c", 20},
		{"d", 24},
		{"e", 28},
	} {
		ptr := uint64(binary.LittleEndian.Uint32(data[field.off : field.off+4]))
		if !looksLikeTracePointer(ptr) {
			continue
		}
		if bytes, err := emu.ReadBytes(ptr, window); err == nil {
			out[field.name+"@"+hex64(ptr)] = hex.EncodeToString(bytes)
		}
	}
	return out
}

func looksLikeTracePointer(ptr uint64) bool {
	switch {
	case ptr >= 0x20000000 && ptr < 0x20400000:
		return true
	case ptr >= 0x10000000 && ptr < 0x18000000:
		return true
	case ptr >= 0xc0000000 && ptr < 0xc1000000:
		return true
	default:
		return false
	}
}

func installVMDump(rt *runtime.QSecRuntime) (func(), error) {
	dir := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_DIR"))
	if dir == "" || rt == nil || rt.Emu == nil || rt.Module == nil {
		return func() {}, nil
	}
	targetText := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_OFFSET"))
	if targetText == "" {
		targetText = "0x9ba6a4"
	}
	targetOff, err := strconv.ParseUint(strings.TrimPrefix(targetText, "0x"), 16, 64)
	if err != nil {
		return nil, fmt.Errorf("parse QSIGN_VM_DUMP_OFFSET=%q: %w", targetText, err)
	}
	after := uint64(275)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_AFTER")); text != "" {
		after, err = strconv.ParseUint(text, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_DUMP_AFTER=%q: %w", text, err)
		}
	}
	start := uint64(0x20000000)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_START")); text != "" {
		start, err = strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_DUMP_START=%q: %w", text, err)
		}
	}
	end := uint64(0x20400000)
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_END")); text != "" {
		end, err = strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_DUMP_END=%q: %w", text, err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var count uint64
	var dumped bool
	addr := rt.Module.Base + targetOff
	stop, err := rt.Emu.HookAddr(addr, func(h *emulator.Hook) {
		if dumped {
			return
		}
		count++
		ptr, ok := readCtxU64(h.Emu(), h.Reg(19), 0x488)
		if !ok || count < after || ptr < start || ptr >= end {
			return
		}
		dumped = true
		if err := dumpVMRegions(h.Emu(), dir, start, end, count, ptr); err != nil {
			fmt.Fprintf(os.Stderr, "vm dump failed: %v\n", err)
		}
	})
	if err != nil {
		return nil, err
	}
	return stop, nil
}

func dumpVMRegions(emu *emulator.Emulator, dir string, start, end, seq, vmip uint64) error {
	mapsPath := filepath.Join(dir, "maps.txt")
	maps, err := os.Create(mapsPath)
	if err != nil {
		return err
	}
	defer maps.Close()
	fmt.Fprintf(maps, "# qsign vm dump seq=%d vmip=%s range=%s-%s\n", seq, hex64(vmip), hex64(start), hex64(end))
	for _, region := range emu.MemoryRegions() {
		if region.End() <= start || region.Addr >= end || region.Prot&emulator.ProtRead == 0 {
			continue
		}
		from := region.Addr
		if from < start {
			from = start
		}
		to := region.End()
		if to > end {
			to = end
		}
		if to <= from {
			continue
		}
		data, err := emu.ReadBytes(from, to-from)
		if err != nil {
			fmt.Fprintf(maps, "%s-%s prot=%d desc=%q read_error=%q\n", hex64(from), hex64(to), region.Prot, region.Desc, err.Error())
			continue
		}
		name := fmt.Sprintf("%016x-%016x.bin", from, to)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(maps, "%s-%s prot=%d desc=%q file=%s sha256=%x\n", hex64(from), hex64(to), region.Prot, region.Desc, name, sum)
	}
	return nil
}

func dumpVMRegionsAtEnd(rt *runtime.QSecRuntime) error {
	dir := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_END_DIR"))
	if dir == "" || rt == nil || rt.Emu == nil {
		return nil
	}
	start, end := uint64(0x20000000), uint64(0x20400000)
	var err error
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_START")); text != "" {
		start, err = strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			return fmt.Errorf("parse QSIGN_VM_DUMP_START=%q: %w", text, err)
		}
	}
	if text := strings.TrimSpace(os.Getenv("QSIGN_VM_DUMP_END")); text != "" {
		end, err = strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			return fmt.Errorf("parse QSIGN_VM_DUMP_END=%q: %w", text, err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return dumpVMRegions(rt.Emu, dir, start, end, 0, 0)
}

func readCtxU64(emu *emulator.Emulator, x19 uint64, off uint64) (uint64, bool) {
	v, err := emu.ReadU64(x19 + off)
	return v, err == nil
}

func dumpRecordRefs(emu *emulator.Emulator, mem map[string]string, prefix string, data []byte, window uint64) {
	if len(data) < 32 || window == 0 {
		return
	}
	for _, off := range []int{0x10, 0x18} {
		ptr := uint64(binary.LittleEndian.Uint32(data[off : off+4]))
		if ptr < 0x10000 {
			continue
		}
		key := fmt.Sprintf("%s_ref_0x%x_0x%x", prefix, off, ptr)
		if _, exists := mem[key]; exists {
			continue
		}
		if ref, err := emu.ReadBytes(ptr, window); err == nil {
			mem[key] = hex.EncodeToString(ref)
		}
	}
}

func hex32(v uint32) string {
	return fmt.Sprintf("0x%08x", v)
}

func hex64(v uint64) string {
	return fmt.Sprintf("0x%x", v)
}

func defaultSmokeInput(protocol config.Protocol) smokeInput {
	defaults := profile.DefaultSmokeInputProfile()
	return smokeInput{
		Version:   protocol.Version,
		Qua:       protocol.Qua,
		UIN:       defaults.UIN,
		AndroidID: defaults.AndroidID,
		GUID:      defaults.GUID,
		Qimei36:   defaults.Qimei36,
		Cmd:       defaults.Cmd,
		BufferHex: defaults.BufferHex,
		Seq:       defaults.Seq,
		SignUIN:   defaults.SignUIN,
	}
}

func (i smokeInput) Env(protocol config.Protocol) env.Data {
	return env.Data{
		UIN:       i.UIN,
		AndroidID: i.AndroidID,
		GUID:      i.GUID,
		Qimei36:   i.Qimei36,
		Protocol:  protocol,
	}
}

func (i smokeInput) SignRequest() (sign.Request, error) {
	buffer, err := hex.DecodeString(i.BufferHex)
	if err != nil {
		return sign.Request{}, err
	}
	return sign.Request{
		Qua:    i.Qua,
		Cmd:    i.Cmd,
		Buffer: buffer,
		Seq:    i.Seq,
		UIN:    i.SignUIN,
	}, nil
}
