package runtime

import (
	"encoding/hex"
	"fmt"
	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"
	"os"
	"qsign/internal/env"
	qjni "qsign/internal/jni"
	"strconv"
	"strings"
)

func (r *QSecRuntime) installDetectionBufferTrace() {
	if r == nil || r.Emu == nil || r.Module == nil || r.trace == nil || os.Getenv("QSIGN_TRACE_DETECTION_BUFFER") != "1" {
		return
	}
	const bufferAddr = 0x40156380
	const bufferSize = 0x220
	const hashBufferAddr = 0x40156500
	const hashBufferSize = 0x4c
	const writeHelperOffset = 0x9d6864
	var changes int
	maxChanges := 200
	if s := os.Getenv("QSIGN_TRACE_DETECTION_BUFFER_LIMIT"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			maxChanges = n
		}
	}
	read := func() []byte {
		data, err := r.Emu.ReadBytes(bufferAddr, bufferSize)
		if err != nil {
			return nil
		}
		return data
	}
	readHexAt := func(addr uint64, size uint64) string {
		if addr == 0 || size == 0 {
			return ""
		}
		if size > 0x40 {
			size = 0x40
		}
		data, err := r.Emu.ReadBytes(addr, size)
		if err != nil {
			return fmt.Sprintf("read-error:%v", err)
		}
		return hex.EncodeToString(data)
	}
	readPtr := func(addr uint64) string {
		if addr == 0 {
			return "0x0"
		}
		v, err := r.Emu.ReadU64(addr)
		if err != nil {
			return fmt.Sprintf("read-error:%v", err)
		}
		return fmt.Sprintf("0x%x", v)
	}
	if r.Module.Base != 0 {
		_, _ = r.Emu.HookAddr(r.Module.Base+writeHelperOffset, func(h *emulator.Hook) {
			lr := h.LR()
			r.trace.Emit("DetectionBuffer", "writeHelperEnter", map[string]any{
				"offset":     fmt.Sprintf("0x%x", writeHelperOffset),
				"pc":         fmt.Sprintf("0x%x", h.PC()),
				"lr":         fmt.Sprintf("0x%x", lr),
				"callerSite": h.Emu().NearestSym(lr - 4),
				"x0":         fmt.Sprintf("0x%x", h.Arg(0)),
				"x1":         fmt.Sprintf("0x%x", h.Arg(1)),
				"x2":         fmt.Sprintf("0x%x", h.Arg(2)),
				"x3":         fmt.Sprintf("0x%x", h.Arg(3)),
				"x4":         fmt.Sprintf("0x%x", h.Arg(4)),
				"x5":         fmt.Sprintf("0x%x", h.Arg(5)),
				"x6":         fmt.Sprintf("0x%x", h.Arg(6)),
				"x7":         fmt.Sprintf("0x%x", h.Arg(7)),
				"x8":         fmt.Sprintf("0x%x", h.Reg(8)),
				"x9":         fmt.Sprintf("0x%x", h.Reg(9)),
				"x19":        fmt.Sprintf("0x%x", h.Reg(19)),
				"x20":        fmt.Sprintf("0x%x", h.Reg(20)),
				"x29":        fmt.Sprintf("0x%x", h.Reg(29)),
				"sp":         fmt.Sprintf("0x%x", h.SP()),
				"x0Hex":      readHexAt(h.Arg(0), 0x20),
				"x1Hex":      readHexAt(h.Arg(1), 0x20),
				"x2Hex":      readHexAt(h.Arg(2), 0x20),
			})
		})
	}
	_, _ = r.Emu.HookMemWrite(bufferAddr, bufferAddr+bufferSize, func(h *emulator.Hook, addr uint64, size int, value int64) {
		pc := h.PC()
		symbol := h.Emu().NearestSym(pc)
		if value == 0 && strings.Contains(symbol, "libc.so!memset") {
			return
		}
		if changes >= maxChanges {
			return
		}
		changes++
		lr := h.LR()
		x19 := h.Reg(19)
		x20 := h.Reg(20)
		r.trace.Emit("DetectionBuffer", "change", map[string]any{
			"pc":          fmt.Sprintf("0x%x", pc),
			"writeAddr":   fmt.Sprintf("0x%x", addr),
			"writeOffset": fmt.Sprintf("0x%x", addr-bufferAddr),
			"writeSize":   size,
			"value":       fmt.Sprintf("0x%x", uint64(value)),
			"pcSymbol":    symbol,
			"lr":          fmt.Sprintf("0x%x", lr),
			"callerSite":  h.Emu().NearestSym(lr - 4),
			"change":      changes,
			"x0":          fmt.Sprintf("0x%x", h.Arg(0)),
			"x1":          fmt.Sprintf("0x%x", h.Arg(1)),
			"x2":          fmt.Sprintf("0x%x", h.Arg(2)),
			"x3":          fmt.Sprintf("0x%x", h.Arg(3)),
			"x4":          fmt.Sprintf("0x%x", h.Arg(4)),
			"x5":          fmt.Sprintf("0x%x", h.Arg(5)),
			"x6":          fmt.Sprintf("0x%x", h.Arg(6)),
			"x7":          fmt.Sprintf("0x%x", h.Arg(7)),
			"x8":          fmt.Sprintf("0x%x", h.Reg(8)),
			"x9":          fmt.Sprintf("0x%x", h.Reg(9)),
			"x19":         fmt.Sprintf("0x%x", x19),
			"x19Ptr":      readPtr(x19),
			"x19Hex":      readHexAt(x19, 0x10),
			"x20":         fmt.Sprintf("0x%x", x20),
			"x20Hex":      readHexAt(x20, 0x10),
			"x29":         fmt.Sprintf("0x%x", h.Reg(29)),
			"sp":          fmt.Sprintf("0x%x", h.SP()),
			"bufferHex":   hex.EncodeToString(read()),
			"checkValHex": readHexAt(0x40156482, 0x40),
			"hashHex":     readHexAt(hashBufferAddr, hashBufferSize),
		})
	})
}

func (r *QSecRuntime) installMemWatchTrace() {
	if r == nil || r.Emu == nil || r.trace == nil || os.Getenv("QSIGN_TRACE_MEMWATCH") == "" {
		return
	}
	specs := strings.Split(os.Getenv("QSIGN_TRACE_MEMWATCH"), ",")
	maxChanges := 256
	if s := os.Getenv("QSIGN_TRACE_MEMWATCH_LIMIT"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			maxChanges = n
		}
	}
	readHexAt := func(addr uint64, size uint64) string {
		if addr == 0 || size == 0 {
			return ""
		}
		if size > 0x80 {
			size = 0x80
		}
		data, err := r.Emu.ReadBytes(addr, size)
		if err != nil {
			return fmt.Sprintf("read-error:%v", err)
		}
		return hex.EncodeToString(data)
	}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		parts := strings.SplitN(spec, ":", 2)
		addr, err := strconv.ParseUint(parts[0], 0, 64)
		if err != nil || addr == 0 {
			continue
		}
		size := uint64(0x10)
		if len(parts) == 2 && parts[1] != "" {
			if n, err := strconv.ParseUint(parts[1], 0, 64); err == nil && n > 0 {
				size = n
			}
		}
		start, end := addr, addr+size
		if end <= start {
			continue
		}
		var changes int
		_, _ = r.Emu.HookMemWrite(start, end, func(h *emulator.Hook, writeAddr uint64, writeSize int, value int64) {
			if changes >= maxChanges {
				return
			}
			changes++
			pc := h.PC()
			lr := h.LR()
			r.trace.Emit("MemWatch", "write", map[string]any{
				"range":       fmt.Sprintf("0x%x:0x%x", start, size),
				"writeAddr":   fmt.Sprintf("0x%x", writeAddr),
				"writeOffset": fmt.Sprintf("0x%x", writeAddr-start),
				"writeSize":   writeSize,
				"value":       fmt.Sprintf("0x%x", uint64(value)),
				"pc":          fmt.Sprintf("0x%x", pc),
				"pcSymbol":    h.Emu().NearestSym(pc),
				"lr":          fmt.Sprintf("0x%x", lr),
				"callerSite":  h.Emu().NearestSym(lr - 4),
				"x0":          fmt.Sprintf("0x%x", h.Arg(0)),
				"x1":          fmt.Sprintf("0x%x", h.Arg(1)),
				"x2":          fmt.Sprintf("0x%x", h.Arg(2)),
				"x3":          fmt.Sprintf("0x%x", h.Arg(3)),
				"x4":          fmt.Sprintf("0x%x", h.Arg(4)),
				"x5":          fmt.Sprintf("0x%x", h.Arg(5)),
				"x6":          fmt.Sprintf("0x%x", h.Arg(6)),
				"x7":          fmt.Sprintf("0x%x", h.Arg(7)),
				"x8":          fmt.Sprintf("0x%x", h.Reg(8)),
				"x9":          fmt.Sprintf("0x%x", h.Reg(9)),
				"x19":         fmt.Sprintf("0x%x", h.Reg(19)),
				"x20":         fmt.Sprintf("0x%x", h.Reg(20)),
				"x29":         fmt.Sprintf("0x%x", h.Reg(29)),
				"sp":          fmt.Sprintf("0x%x", h.SP()),
				"rangeHex":    readHexAt(start, size),
			})
		})
	}
}

func loadOptionalPoxy(emu *emulator.Emulator, path string) error {
	if path == "" {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	_, err := emu.LoadLibrary(path)
	return err
}

func (r *QSecRuntime) Close() error {
	if r == nil || r.Emu == nil {
		return nil
	}
	if r.pattern != nil && r.pattern.stop != nil {
		r.pattern.stop()
		r.pattern.stop = nil
	}
	return r.Emu.Close()
}

func (r *QSecRuntime) SetEnv(envData env.Data) {
	if r == nil {
		return
	}
	r.Env = envData
	if r.Global != nil {
		r.Global.Set("qimei36", strings.ToLower(envData.Qimei36))
		r.Global.Set("guid", strings.ToLower(envData.GUID))
		r.Global.Set("uin", fmt.Sprintf("%d", envData.UIN))
	}
}

func (r *QSecRuntime) ChangeUin(envData env.Data) error {
	if r == nil {
		return nil
	}
	r.SetEnv(envData)
	if r.Emu == nil {
		return nil
	}
	uin := fmt.Sprintf("%d", envData.UIN)
	if err := r.InitDtnUin(uin); err != nil {
		return err
	}
	return r.DispatchEvent("Kicked", uin)
}

func (r *QSecRuntime) DispatchEvent(cmd string, uin string) error {
	if r == nil || r.Emu == nil {
		return nil
	}
	signRef := r.NewObjectRef("com/tencent/mobileqq/sign/QQSecuritySign", nil, true)
	if r.Emu.HasNativeMethod("com/tencent/mobileqq/sign/QQSecuritySign", "dispatchEvent", "(Ljava/lang/String;Ljava/lang/String;Lcom/tencent/mobileqq/fe/EventCallback;)V") {
		callbackRef := r.NewObjectRef("com/tencent/mobileqq/fe/EventCallback", nil, true)
		_, err := r.Emu.CallNativeInstance(
			signRef,
			"com/tencent/mobileqq/sign/QQSecuritySign",
			"dispatchEvent",
			"(Ljava/lang/String;Ljava/lang/String;Lcom/tencent/mobileqq/fe/EventCallback;)V",
			emulator.ArgString(cmd),
			emulator.ArgString(uin),
			emulator.ArgRef(callbackRef),
		)
		return err
	}
	_, err := r.Emu.CallNativeInstance(
		signRef,
		"com/tencent/mobileqq/sign/QQSecuritySign",
		"dispatchEvent",
		"(Ljava/lang/String;Ljava/lang/String;)V",
		emulator.ArgString(cmd),
		emulator.ArgString(uin),
	)
	return err
}

func (r *QSecRuntime) NewObjectRef(className string, value any, unique bool) dvm.Ref {
	if unique {
		if ref, ok := r.objects[className]; ok {
			return ref
		}
	}
	ref := r.VM.NewObject(r.VM.ResolveClass(className), value)
	if unique {
		r.objects[className] = ref
	}
	return ref
}

func (r *QSecRuntime) installHooks() {
	if r == nil || r.Emu == nil {
		return
	}
	r.installDlopenHooks()
	_ = r.Emu.ReplaceSymbol("memcmp", func(h *emulator.Hook) uint64 {
		left := h.Arg(0)
		right := h.Arg(1)
		size := h.Arg(2)
		if left > 0x100000000 || right > 0x100000000 {
			return nativeMinusOne()
		}
		a, errA := h.Emu().ReadBytes(left, size)
		b, errB := h.Emu().ReadBytes(right, size)
		if errA != nil || errB != nil {
			return nativeMinusOne()
		}
		return uint64(int64(memcmpBytes(a, b)))
	})
	_ = r.Emu.ReplaceSymbol("strlen", func(h *emulator.Hook) uint64 {
		ptr := h.Arg(0)
		if _, ok := h.Emu().FindMemoryRegion(ptr); !ok && ptr >= 0x20000000 && ptr <= 0x30000000 {
			return nativeMinusOne()
		}
		text, err := h.Emu().ReadCString(ptr)
		if err != nil {
			return nativeMinusOne()
		}
		return uint64(len(text))
	})
	if !installGlobalMemcpyHook(r.memcpyDetectionEnabled()) {
		return
	}
	_ = r.Emu.ReplaceSymbol("memcpy", func(h *emulator.Hook) uint64 {
		dest := h.Arg(0)
		src := h.Arg(1)
		size := h.Arg(2)
		if executableMemcpyDest(h.Emu(), dest) {
			data, err := h.Emu().ReadBytes(src, size)
			if err == nil {
				r.captureMemcpyDetection(h, dest, src, size, data)
				if patchExecutableMemcpyPayload(data) {
					_ = h.Emu().WriteBytes(src, data)
				}
				_ = h.Emu().WriteBytes(dest, data)
			}
			return dest
		}
		if size == 64 {
			data, err := h.Emu().ReadBytes(src, size)
			if err == nil {
				r.captureMemcpyDetection(h, dest, src, size, data)
			}
		}
		copyMemcpyBytes(h.Emu(), dest, src, size)
		return dest
	})
}

func copyMemcpyBytes(emu *emulator.Emulator, dest, src, size uint64) {
	if err := emu.CopyBytes(dest, src, size); err == nil {
		return
	}
	if data, err := emu.ReadBytes(src, size); err == nil {
		_ = emu.WriteBytes(dest, data)
	}
}

func (r *QSecRuntime) installMemcpyDetectionHook() {
	if r == nil || r.Emu == nil || r.Module == nil || !installMemcpyDetectionHook(r.memcpyDetectionEnabled()) {
		return
	}
	const memcpyWrapOffset = 0x9af108
	_, _ = r.Emu.HookAddr(r.Module.Base+memcpyWrapOffset, func(h *emulator.Hook) {
		dest := h.Arg(0)
		src := h.Arg(1)
		size := h.Arg(2)
		data, err := h.Emu().ReadBytes(src, size)
		if err != nil {
			return
		}
		r.captureMemcpyDetection(h, dest, src, size, data)
		if executableMemcpyDest(h.Emu(), dest) && patchExecutableMemcpyPayload(data) {
			_ = h.Emu().WriteBytes(src, data)
		}
	})
}

func (r *QSecRuntime) captureMemcpyDetection(h *emulator.Hook, dest, src, size uint64, data []byte) {
	if !memcpyDetectionCandidate(data) {
		return
	}
	detection := qjni.DetectMemcpy(data)
	if detection == nil {
		return
	}
	r.Global.Set("Detection", detection)
	r.Global.Set("Detection.source", "memcpy")
	lr := h.LR()
	callsite := uint64(0)
	if lr >= 4 {
		callsite = lr - 4
	}
	parentLR := uint64(0)
	parentCallsite := uint64(0)
	if fp := h.Reg(29); fp != 0 {
		if value, err := h.Emu().ReadU64(fp + 8); err == nil {
			parentLR = value
			if parentLR >= 4 {
				parentCallsite = parentLR - 4
			}
		}
	}
	if r.trace != nil {
		r.trace.Emit("Detection", "memcpy", map[string]any{
			"dest":           fmt.Sprintf("0x%x", dest),
			"src":            fmt.Sprintf("0x%x", src),
			"size":           size,
			"lr":             fmt.Sprintf("0x%x", lr),
			"callsite":       fmt.Sprintf("0x%x", callsite),
			"caller":         h.Emu().NearestSym(callsite),
			"parentLR":       fmt.Sprintf("0x%x", parentLR),
			"parentCallsite": fmt.Sprintf("0x%x", parentCallsite),
			"parentCaller":   h.Emu().NearestSym(parentCallsite),
			"checkVal":       detection.CheckVal,
			"xorVal":         detection.XorVal,
			"maskVal":        detection.MaskVal,
			"bitVal":         detection.BitVal,
		})
	}
	if r.verbose {
		fmt.Printf("[qsign] Detection memcpy dest=0x%x src=0x%x size=%d lr=0x%x callsite=0x%x (%s) parent=0x%x (%s) checkVal=%x\n",
			dest, src, size, lr, callsite, h.Emu().NearestSym(callsite), parentCallsite, h.Emu().NearestSym(parentCallsite), data)
	}
}

func (r *QSecRuntime) memcpyDetectionEnabled() bool {
	if r == nil || r.Config == nil || r.Config.Runtime.MemcpyDetection == nil {
		return true
	}
	return *r.Config.Runtime.MemcpyDetection != 0
}

func installMemcpyDetectionHook(enabled bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("QSIGN_MEMCPY_DETECTION"))) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("QSIGN_MEMCPY_HOOK"))) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	if !enabled {
		return false
	}
	return true
}

func installGlobalMemcpyHook(enabled bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("QSIGN_MEMCPY_HOOK"))) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	default:
		return enabled
	}
}

func memcpyDetectionCandidate(data []byte) bool {
	return len(data) == 64 && data[61] == 0x0a && data[62] == 0x21 && data[63] == 0x3c
}

func executableMemcpyDest(emu *emulator.Emulator, dest uint64) bool {
	region, ok := emu.FindMemoryRegion(dest)
	return ok && region.Prot&emulator.ProtExec != 0
}

func (r *QSecRuntime) installDlopenHooks() {
	for _, name := range []string{"dlopen", "android_dlopen_ext"} {
		symbol := name
		_, _ = r.Emu.HookSymbol(symbol, func(h *emulator.Hook) {
			path, err := h.Emu().ReadCString(h.Arg(0))
			if err != nil {
				return
			}
			block := path == "libfekit.so"
			if r.trace != nil {
				r.trace.Emit("NativeHook", symbol, map[string]any{
					"path":    path,
					"mode":    fmt.Sprintf("0x%x", h.Arg(1)),
					"blocked": block,
					"lr":      fmt.Sprintf("0x%x", h.LR()),
					"caller":  h.Emu().NearestSym(h.LR() - 4),
				})
			}
			if !block {
				return
			}
			h.SetArg(0, nativeMinusOne())
			h.SetPC(h.LR())
		})
	}
}

func nativeMinusOne() uint64 {
	return ^uint64(0)
}

func memcmpBytes(a []byte, b []byte) int32 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return int32(a[i]) - int32(b[i])
		}
	}
	return int32(len(a) - len(b))
}
