package runtime

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/sisi0318/gonidbg/emulator"
)

const (
	defaultMemoryPatternLimit   = 256
	defaultMemoryPatternContext = 32
	memoryPatternScanChunk      = 1 << 20
)

type memoryPatternTrace struct {
	mu      sync.Mutex
	pattern []byte
	limit   int
	context int
	events  int
	stage   string
	seen    map[uint64]string
	stop    func()
}

func (r *QSecRuntime) installMemoryPatternTrace() error {
	text := strings.TrimSpace(os.Getenv("QSIGN_TRACE_PATTERN"))
	if text == "" || r == nil || r.Emu == nil || r.trace == nil {
		return nil
	}
	pattern, err := decodeMemoryPattern(text)
	if err != nil {
		return fmt.Errorf("parse QSIGN_TRACE_PATTERN: %w", err)
	}
	watchStart, watchEnd, err := memoryPatternRange(os.Getenv("QSIGN_TRACE_PATTERN_RANGE"))
	if err != nil {
		return fmt.Errorf("parse QSIGN_TRACE_PATTERN_RANGE: %w", err)
	}
	trace := &memoryPatternTrace{
		pattern: pattern,
		limit:   positiveEnvInt("QSIGN_TRACE_PATTERN_LIMIT", defaultMemoryPatternLimit),
		context: positiveEnvInt("QSIGN_TRACE_PATTERN_CONTEXT", defaultMemoryPatternContext),
		stage:   "loaded",
		seen:    make(map[uint64]string),
	}
	if trace.context < len(trace.pattern) {
		trace.context = len(trace.pattern)
	}
	r.pattern = trace
	if r.Emu.Engine() == "unicorn" && memoryPatternLiveEnabled(os.Getenv("QSIGN_TRACE_PATTERN_LIVE")) {
		stop, err := r.Emu.HookMemWrite(watchStart, watchEnd, func(h *emulator.Hook, addr uint64, size int, value int64) {
			r.traceMemoryPatternWrite(h, addr, size, value)
		})
		if err != nil {
			r.pattern = nil
			return fmt.Errorf("install memory pattern write hook: %w", err)
		}
		trace.stop = stop
	}
	r.scanMemoryPattern("loaded")
	return nil
}

func memoryPatternLiveEnabled(text string) bool {
	text = strings.TrimSpace(text)
	return text == "" || text == "1" || strings.EqualFold(text, "true")
}

func memoryPatternRange(text string) (uint64, uint64, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, ^uint64(0), nil
	}
	parts := strings.SplitN(text, ":", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("expected start:end")
	}
	start, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 0, 64)
	if err != nil {
		return 0, 0, err
	}
	end, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 0, 64)
	if err != nil {
		return 0, 0, err
	}
	if end <= start {
		return 0, 0, fmt.Errorf("end must be greater than start")
	}
	return start, end, nil
}

func decodeMemoryPattern(text string) ([]byte, error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "0x"))
	text = strings.ReplaceAll(text, " ", "")
	if text == "" || len(text)%2 != 0 {
		return nil, fmt.Errorf("hex value must contain complete bytes")
	}
	pattern, err := hex.DecodeString(text)
	if err != nil {
		return nil, err
	}
	return pattern, nil
}

func positiveEnvInt(name string, fallback int) int {
	text := strings.TrimSpace(os.Getenv(name))
	if text == "" {
		return fallback
	}
	value, err := strconv.Atoi(text)
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

func (r *QSecRuntime) beginMemoryPatternStage(stage string) func() {
	if r == nil || r.pattern == nil {
		return func() {}
	}
	r.pattern.mu.Lock()
	r.pattern.stage = stage
	r.pattern.mu.Unlock()
	return func() {
		r.scanMemoryPattern(stage + "-complete")
	}
}

func (r *QSecRuntime) traceMemoryPatternWrite(_ *emulator.Hook, addr uint64, size int, value int64) {
	trace := r.pattern
	if trace == nil || size <= 0 || size > 8 {
		return
	}
	region, ok := r.Emu.FindMemoryRegion(addr)
	if !ok || region.Prot&emulator.ProtWrite == 0 {
		return
	}
	data := memoryPatternWriteBytes(size, value)
	for _, off := range memoryPatternOffsets(data, trace.pattern) {
		r.emitMemoryPatternWrite(trace.currentStage(), addr+uint64(off), addr, size, value, data, region.Desc, region.Addr, region.Prot)
	}
}

func memoryPatternWriteBytes(size int, value int64) []byte {
	if size <= 0 || size > 8 {
		return nil
	}
	data := make([]byte, size)
	v := uint64(value)
	for i := 0; i < size; i++ {
		data[i] = byte(v >> (8 * i))
	}
	return data
}

func memoryPatternOffsets(data, pattern []byte) []int {
	var offsets []int
	for base := 0; base <= len(data)-len(pattern); {
		off := bytes.Index(data[base:], pattern)
		if off < 0 {
			break
		}
		off += base
		offsets = append(offsets, off)
		base = off + 1
	}
	return offsets
}

func (r *QSecRuntime) scanMemoryPattern(stage string) {
	trace := r.pattern
	if trace == nil {
		return
	}
	for _, region := range r.Emu.MemoryRegions() {
		if region.Prot&emulator.ProtRead == 0 || region.Prot&emulator.ProtWrite == 0 {
			continue
		}
		for start := region.Addr; start < region.End(); {
			end := start + memoryPatternScanChunk
			if end < start || end > region.End() {
				end = region.End()
			}
			readEnd := end + uint64(len(trace.pattern)-1) + uint64(trace.context)
			if readEnd < end || readEnd > region.End() {
				readEnd = region.End()
			}
			data, err := r.Emu.ReadBytes(start, readEnd-start)
			if err == nil {
				for _, off := range memoryPatternOffsets(data, trace.pattern) {
					hit := start + uint64(off)
					if hit >= end {
						break
					}
					r.emitMemoryPatternHit("scan", stage, hit, data[off:])
				}
			}
			start = end
		}
	}
}

func (t *memoryPatternTrace) currentStage() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stage
}

func (r *QSecRuntime) emitMemoryPatternWrite(stage string, addr, writeAddr uint64, size int, value int64, data []byte, regionDesc string, regionAddr uint64, regionProt int) {
	trace := r.pattern
	if trace == nil {
		return
	}
	trace.mu.Lock()
	if trace.events >= trace.limit {
		trace.mu.Unlock()
		return
	}
	trace.events++
	sequence := trace.events
	trace.mu.Unlock()
	r.trace.Emit("MemoryPattern", "write", map[string]any{
		"sequence":     sequence,
		"pattern":      hex.EncodeToString(trace.pattern),
		"stage":        stage,
		"address":      fmt.Sprintf("0x%x", addr),
		"writeAddr":    fmt.Sprintf("0x%x", writeAddr),
		"writeSize":    size,
		"writeValue":   fmt.Sprintf("0x%x", uint64(value)),
		"writeBytes":   hex.EncodeToString(data),
		"region":       regionDesc,
		"regionStart":  fmt.Sprintf("0x%x", regionAddr),
		"regionOffset": fmt.Sprintf("0x%x", addr-regionAddr),
		"regionProt":   regionProt,
	})
}

func (r *QSecRuntime) emitMemoryPatternHit(event, stage string, addr uint64, data []byte) {
	trace := r.pattern
	if trace == nil {
		return
	}
	if len(data) > trace.context {
		data = data[:trace.context]
	}
	contextHex := hex.EncodeToString(data)
	trace.mu.Lock()
	if trace.events >= trace.limit || (event == "scan" && trace.seen[addr] == contextHex) {
		trace.mu.Unlock()
		return
	}
	trace.events++
	sequence := trace.events
	trace.seen[addr] = contextHex
	trace.mu.Unlock()

	region, _ := r.Emu.FindMemoryRegion(addr)
	fields := map[string]any{
		"sequence":     sequence,
		"pattern":      hex.EncodeToString(trace.pattern),
		"stage":        stage,
		"address":      fmt.Sprintf("0x%x", addr),
		"bytes":        contextHex,
		"region":       region.Desc,
		"regionStart":  fmt.Sprintf("0x%x", region.Addr),
		"regionOffset": fmt.Sprintf("0x%x", addr-region.Addr),
		"regionProt":   region.Prot,
	}
	r.trace.Emit("MemoryPattern", event, fields)
}
