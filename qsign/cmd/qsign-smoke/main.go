package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sisi0318/gonidbg/dvm"
	"github.com/sisi0318/gonidbg/emulator"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/qq"
	"qsign/internal/runtime"
	"qsign/internal/session"
	"qsign/internal/sign"
	"qsign/internal/tracejson"
)

type smokeInput struct {
	Version    string `json:"version"`
	Qua        string `json:"qua"`
	UIN        int64  `json:"uin"`
	AndroidID  string `json:"androidId"`
	GUID       string `json:"guid"`
	Qimei36    string `json:"qimei36"`
	Cmd        string `json:"cmd"`
	BufferHex  string `json:"bufferHex"`
	Seq        int32  `json:"seq"`
	SignUIN    string `json:"signUin"`
	Epoch      int64  `json:"epoch,omitempty"`
	RandomSeed string `json:"randomSeed,omitempty"`
	UID        int32  `json:"uid,omitempty"`
}

type signJSON struct {
	Input   smokeInput   `json:"input"`
	OK      bool         `json:"ok"`
	Result  signResult   `json:"result"`
	Debug   debugJSON    `json:"debug,omitempty"`
	Packets []packetJSON `json:"packets"`
	Compare *comparison  `json:"compare,omitempty"`
}

type compactSignJSON struct {
	Input       smokeInput       `json:"input"`
	OK          bool             `json:"ok"`
	Result      signResult       `json:"result"`
	Debug       compactDebugJSON `json:"debug,omitempty"`
	Packets     []compactPacket  `json:"packets,omitempty"`
	PacketCount int              `json:"packetCount"`
	Compare     *comparison      `json:"compare,omitempty"`
}

type compactDebugJSON struct {
	DetectionSource  string            `json:"detectionSource,omitempty"`
	DetectionSummary *detectionSummary `json:"detectionSummary,omitempty"`
}

type bytesJSON struct {
	Input  smokeInput `json:"input"`
	OK     bool       `json:"ok"`
	Mode   string     `json:"mode"`
	Result byteResult `json:"result"`
	Debug  debugJSON  `json:"debug,omitempty"`
}

type byteResult struct {
	Hex    string `json:"hex"`
	Length int    `json:"length"`
}

type signResult struct {
	Sign            string `json:"sign"`
	Extra           string `json:"extra"`
	Token           string `json:"token"`
	HasNonEmptyPart bool   `json:"hasNonEmptyPart"`
}

type packetJSON struct {
	Cmd        string `json:"cmd"`
	DataHex    string `json:"dataHex"`
	CallbackID int64  `json:"callbackId"`
}

type compactPacket struct {
	Cmd        string `json:"cmd"`
	CallbackID int64  `json:"callbackId"`
	DataLength int    `json:"dataLength"`
	DataPrefix string `json:"dataPrefix,omitempty"`
}

type debugJSON struct {
	Detection                    any               `json:"detection,omitempty"`
	DetectionSource              string            `json:"detectionSource,omitempty"`
	DetectionSummary             *detectionSummary `json:"detectionSummary,omitempty"`
	FEBoundTransformInput        string            `json:"feBoundTransformInput,omitempty"`
	FEBoundTransformInputSummary *hexSummary       `json:"feBoundTransformInputSummary,omitempty"`
	EstDataSummary               *hexSummary       `json:"estDataSummary,omitempty"`
	EstInfo                      string            `json:"estInfo,omitempty"`
	EstInfoMatchesResult         *bool             `json:"estInfoMatchesResult,omitempty"`
	RandomReads                  any               `json:"randomReads,omitempty"`
}

type detectionSummary struct {
	CheckValByteLength int    `json:"checkValByteLength"`
	MemcpyKey          int    `json:"memcpyKey"`
	MemcpyIndex        int    `json:"memcpyIndex"`
	FeatureSuffix      string `json:"featureSuffix"`
	ExtractedHex       string `json:"extractedHex"`
	MaskVal            string `json:"maskVal,omitempty"`
	BitVal             string `json:"bitVal,omitempty"`
	CheckValPrefix     string `json:"checkValPrefix"`
}

type hexSummary struct {
	ByteLength int    `json:"byteLength"`
	SHA256     string `json:"sha256"`
	PrefixHex  string `json:"prefixHex"`
}

type comparison struct {
	BaselinePath        string                        `json:"baselinePath"`
	Matches             map[string]bool               `json:"matches"`
	Notes               []string                      `json:"notes"`
	PacketDiffs         []packetDiff                  `json:"packetDiffs,omitempty"`
	DetectionDiffs      map[string][2]string          `json:"detectionDiffs,omitempty"`
	DetectionFieldDiffs map[string]detectionFieldDiff `json:"detectionFieldDiffs,omitempty"`
	Baseline            *baselineCompare              `json:"baseline,omitempty"`
	Differences         map[string][2]string          `json:"differences,omitempty"`
}

type packetDiff struct {
	Index              int    `json:"index"`
	CmdMatches         bool   `json:"cmdMatches"`
	CallbackIDMatches  bool   `json:"callbackIdMatches"`
	DataMatches        bool   `json:"dataMatches"`
	BaselineDataLength int    `json:"baselineDataLength"`
	OutputDataLength   int    `json:"outputDataLength"`
	FirstDataDiffByte  int    `json:"firstDataDiffByte"`
	BaselineDataSHA256 string `json:"baselineDataSha256"`
	OutputDataSHA256   string `json:"outputDataSha256"`
	BaselineDataPrefix string `json:"baselineDataPrefix"`
	OutputDataPrefix   string `json:"outputDataPrefix"`
}

type detectionFieldDiff struct {
	BaselineLength     int    `json:"baselineLength"`
	OutputLength       int    `json:"outputLength"`
	BaselineByteLength int    `json:"baselineByteLength,omitempty"`
	OutputByteLength   int    `json:"outputByteLength,omitempty"`
	FirstDiffChar      int    `json:"firstDiffChar"`
	FirstDiffByte      *int   `json:"firstDiffByte,omitempty"`
	BaselineSHA256     string `json:"baselineSha256"`
	OutputSHA256       string `json:"outputSha256"`
	BaselinePrefix     string `json:"baselinePrefix"`
	OutputPrefix       string `json:"outputPrefix"`
	BaselineHex        bool   `json:"baselineHex"`
	OutputHex          bool   `json:"outputHex"`
}

type baselineCompare struct {
	Metadata *baselineMetadata `json:"metadata,omitempty"`
	Input    struct {
		Version string `json:"version"`
		Qua     string `json:"qua"`
	} `json:"input"`
	Result    signResult   `json:"result"`
	Detection any          `json:"detection"`
	Packets   []packetJSON `json:"packets"`
}

type baselineMetadata struct {
	GeneratedAtEpochMillis int64  `json:"generatedAtEpochMillis,omitempty"`
	GeneratedAtISO8601     string `json:"generatedAtIso8601,omitempty"`
}

func main() {
	configPath := filepath.Join("..", "qsign", "config.json")
	mode := "config"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if len(os.Args) > 2 {
		configPath = os.Args[2]
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	version := profile.DefaultQSignVersion
	if mode == "compare-baseline" {
		if override := strings.TrimSpace(os.Getenv("QSIGN_VERSION")); override != "" {
			version = override
		}
	}
	protocol, err := cfg.MustProtocol(version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "select protocol: %v\n", err)
		os.Exit(1)
	}
	input := defaultSmokeInput(protocol)
	if qua := smokeQUAOverride(mode); qua != "" {
		input.Qua = qua
	} else if version == "9.1.55" {
		input.Qua = "V1_AND_SQ_9.1.55_9218_YYB_D"
	}
	controls := smokeRuntimeControls(mode)
	trace, err := tracejson.Open(os.Getenv("QSIGN_TRACE_JSON"), "go")
	if err != nil {
		fmt.Fprintf(os.Stderr, "trace json: %v\n", err)
		os.Exit(1)
	}
	defer trace.Close()
	input.Epoch = controls.Epoch
	input.RandomSeed = controls.RandomSeed
	input.UID = profile.RuntimeUID(controls.Epoch, controls.UID)
	if mode == "load" || mode == "init" || mode == "sign" || mode == "sign-json" || mode == "compare-baseline" || mode == "energy-json" || mode == "est-json" || mode == "xwdebug-json" || mode == "bytedata-json" {
		envData := input.Env(protocol)
		if mode == "sign" || mode == "sign-json" || mode == "compare-baseline" {
			output, err := runSign(context.Background(), cfg, protocol, input, mode, controls, trace)
			if err != nil {
				fmt.Fprintf(os.Stderr, "sign: %v\n", err)
				os.Exit(1)
			}
			if mode == "compare-baseline" {
				baselinePath := filepath.Join("..", "docs", "baselines", "qsign-9.1.16-smoke.json")
				cmp, err := compareWithBaseline(output, baselinePath)
				if err != nil {
					fmt.Fprintf(os.Stderr, "compare baseline: %v\n", err)
					os.Exit(1)
				}
				output.Compare = cmp
			}
			if mode == "sign-json" || mode == "compare-baseline" {
				value := any(output)
				if mode == "sign-json" && !fullSmokeJSON() {
					value = compactSignOutput(output)
				}
				if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
					fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
					os.Exit(1)
				}
				return
			}
			fmt.Printf("qsign sign ok: sign=%s extra=%s token=%s packets=%d\n", output.Result.Sign, output.Result.Extra, output.Result.Token, len(output.Packets))
			return
		}
		if mode == "energy-json" || mode == "est-json" || mode == "xwdebug-json" || mode == "bytedata-json" {
			output, err := runBytesMode(context.Background(), cfg, protocol, input, mode, controls)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", mode, err)
				os.Exit(1)
			}
			if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
				fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
				os.Exit(1)
			}
			return
		}
		rt, err := runtime.New(runtime.Options{
			RepoRoot:   "..",
			Config:     cfg,
			Protocol:   protocol,
			Env:        envData,
			Engine:     "unicorn",
			Verbose:    controls.Verbose,
			Epoch:      input.Epoch,
			RandomSeed: input.RandomSeed,
			UID:        input.UID,
			PID:        controls.PID,
			PPID:       controls.PPID,
			InitSlices: smokeThreadSlices(mode, "QSIGN_INIT_THREAD_SLICES", 0),
			PreSlices:  smokeThreadSlices(mode, "QSIGN_PRE_SIGN_THREAD_SLICES", 0),
			PostSlices: smokeThreadSlices(mode, "QSIGN_POST_SIGN_THREAD_SLICES", 0),
			Trace:      trace,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "load libfekit: %v\n", err)
			os.Exit(1)
		}
		defer rt.Close()
		stopTraceHooks, err := installSmokeTraceHooks(rt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trace hooks: %v\n", err)
			os.Exit(1)
		}
		defer stopTraceHooks()
		if mode == "init" {
			if err := rt.InitFEKit(); err != nil {
				fmt.Fprintf(os.Stderr, "init FEKit: %v\n", err)
				os.Exit(1)
			}
			if err := dumpVMRegionsAtEnd(rt); err != nil {
				fmt.Fprintf(os.Stderr, "vm dump end: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("qsign runtime initialized: version=%s engine=%s module=%s packets=%d\n", protocol.Version, rt.Emu.Engine(), rt.Module.Name, len(rt.Global.Packets()))
			return
		}
		fmt.Printf("qsign runtime loaded: version=%s engine=%s module=%s\n", protocol.Version, rt.Emu.Engine(), rt.Module.Name)
		return
	}
	fmt.Printf("qsign skeleton ok: version=%s qua=%s path=%s\n", protocol.Version, protocol.Qua, protocol.Path)
}

func smokeQUAOverride(mode string) string {
	if mode != "compare-baseline" {
		return ""
	}
	return strings.TrimSpace(os.Getenv("QSIGN_QUA"))
}

func smokeRuntimeControls(mode string) profile.RuntimeControls {
	if mode == "compare-baseline" {
		return profile.RuntimeControlsFromEnv(os.Getenv)
	}
	return profile.DefaultRuntimeControls()
}

func smokeThreadSlices(mode string, name string, fallback int) int {
	if mode != "compare-baseline" {
		return fallback
	}
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	slices, err := strconv.Atoi(value)
	if err != nil || slices < 0 {
		return fallback
	}
	return slices
}

func fullSmokeJSON() bool {
	value := strings.TrimSpace(os.Getenv("QSIGN_SMOKE_FULL_JSON"))
	return value == "1" || strings.EqualFold(value, "true")
}

func compactSignOutput(output signJSON) compactSignJSON {
	packets := make([]compactPacket, len(output.Packets))
	for i, packet := range output.Packets {
		prefix := packet.DataHex
		if len(prefix) > 64 {
			prefix = prefix[:64]
		}
		packets[i] = compactPacket{
			Cmd:        packet.Cmd,
			CallbackID: packet.CallbackID,
			DataLength: len(packet.DataHex) / 2,
			DataPrefix: prefix,
		}
	}
	return compactSignJSON{
		Input:  output.Input,
		OK:     output.OK,
		Result: output.Result,
		Debug: compactDebugJSON{
			DetectionSource:  output.Debug.DetectionSource,
			DetectionSummary: output.Debug.DetectionSummary,
		},
		Packets:     packets,
		PacketCount: len(output.Packets),
		Compare:     output.Compare,
	}
}

func installSmokeTraceHooks(rt *runtime.QSecRuntime) (func(), error) {
	type hookInstaller struct {
		name string
		fn   func(*runtime.QSecRuntime) (func(), error)
	}
	var stops []func()
	installers := []hookInstaller{
		{"trace code", installTraceCode},
		{"vm hook", installVMHook},
		{"vm probe", installVMProbe},
		{"vm trace", installVMTrace},
		{"vm dump", installVMDump},
		{"vm record trace", installVMRecordTrace},
		{"vm watch trace", installVMWatchTrace},
	}
	for _, installer := range installers {
		stop, err := installer.fn(rt)
		if err != nil {
			for i := len(stops) - 1; i >= 0; i-- {
				stops[i]()
			}
			return nil, fmt.Errorf("%s: %w", installer.name, err)
		}
		stops = append(stops, stop)
	}
	return func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	}, nil
}

func installTraceCode(rt *runtime.QSecRuntime) (func(), error) {
	path := strings.TrimSpace(os.Getenv("QSIGN_TRACE_CODE"))
	if path == "" || rt == nil || rt.Emu == nil || rt.Module == nil || rt.Module.Img == nil {
		return func() {}, nil
	}
	var w io.Writer = os.Stderr
	var closeFile func() error
	if path != "-" && !strings.EqualFold(path, "stderr") {
		f, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		w = f
		closeFile = f.Close
	}
	begin := rt.Module.Base
	end := rt.Module.Base + rt.Module.Img.LoadSpan
	if text := strings.TrimSpace(os.Getenv("QSIGN_TRACE_CODE_BEGIN")); text != "" {
		v, err := strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			if closeFile != nil {
				_ = closeFile()
			}
			return nil, fmt.Errorf("parse QSIGN_TRACE_CODE_BEGIN=%q: %w", text, err)
		}
		begin = v
	}
	if text := strings.TrimSpace(os.Getenv("QSIGN_TRACE_CODE_END")); text != "" {
		v, err := strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			if closeFile != nil {
				_ = closeFile()
			}
			return nil, fmt.Errorf("parse QSIGN_TRACE_CODE_END=%q: %w", text, err)
		}
		end = v
	}
	if text := strings.TrimSpace(os.Getenv("QSIGN_TRACE_CODE_OFFSET_BEGIN")); text != "" {
		v, err := strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			if closeFile != nil {
				_ = closeFile()
			}
			return nil, fmt.Errorf("parse QSIGN_TRACE_CODE_OFFSET_BEGIN=%q: %w", text, err)
		}
		begin = rt.Module.Base + v
	}
	if text := strings.TrimSpace(os.Getenv("QSIGN_TRACE_CODE_OFFSET_END")); text != "" {
		v, err := strconv.ParseUint(strings.TrimPrefix(text, "0x"), 16, 64)
		if err != nil {
			if closeFile != nil {
				_ = closeFile()
			}
			return nil, fmt.Errorf("parse QSIGN_TRACE_CODE_OFFSET_END=%q: %w", text, err)
		}
		end = rt.Module.Base + v
	}
	hook, err := rt.Emu.TraceCode(begin, end)
	if err != nil {
		if closeFile != nil {
			_ = closeFile()
		}
		return nil, err
	}
	hook.SetRedirect(w)
	return func() {
		hook.StopTrace()
		if closeFile != nil {
			_ = closeFile()
		}
	}, nil
}

func installVMHook(rt *runtime.QSecRuntime) (func(), error) {
	targetText := strings.TrimSpace(os.Getenv("QSIGN_VM_HOOK"))
	if targetText == "" || rt == nil || rt.Emu == nil || rt.Module == nil {
		return func() {}, nil
	}
	targetOff, err := strconv.ParseUint(strings.TrimPrefix(targetText, "0x"), 16, 64)
	if err != nil {
		return nil, fmt.Errorf("parse QSIGN_VM_HOOK=%q: %w", targetText, err)
	}
	limit := uint64(200)
	if limitText := strings.TrimSpace(os.Getenv("QSIGN_VM_HOOK_LIMIT")); limitText != "" {
		limit, err = strconv.ParseUint(limitText, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse QSIGN_VM_HOOK_LIMIT=%q: %w", limitText, err)
		}
	}
	var count uint64
	var muted bool
	addr := rt.Module.Base + targetOff
	stop, err := rt.Emu.HookAddr(addr, func(h *emulator.Hook) {
		if muted {
			return
		}
		count++
		x19 := h.Reg(19)
		w13 := uint32(h.Reg(13))
		w14 := uint32(h.Reg(14))
		w8 := uint32(h.Reg(8))
		w9 := uint32(h.Reg(9))
		fmt.Fprintf(os.Stderr, "[vmhook] #%d off=0x%x pc=0x%x w13=0x%08x w14=0x%08x w8=0x%08x w9=0x%08x x19=0x%x",
			count, targetOff, h.PC(), w13, w14, w8, w9, x19)
		for _, off := range []uint64{0x190, 0x300, 0x484, 0x488, 0x490, 0x6e8, 0x6f0, 0x820, 0x890} {
			if v, err := h.Emu().ReadU64(x19 + off); err == nil {
				fmt.Fprintf(os.Stderr, " [x19+0x%x]=0x%x", off, v)
			}
		}
		fmt.Fprintln(os.Stderr)
		if limit > 0 && count >= limit {
			muted = true
		}
	})
	if err != nil {
		return nil, err
	}
	return stop, nil
}

type vmProbeRecord struct {
	Seq     uint64            `json:"seq"`
	Offset  string            `json:"offset"`
	PC      string            `json:"pc"`
	Regs    map[string]string `json:"regs"`
	CtxHits map[string]string `json:"ctxHits,omitempty"`
}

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

type vmTraceRecord struct {
	Seq     uint64               `json:"seq"`
	Event   uint64               `json:"event,omitempty"`
	Offset  string               `json:"offset"`
	PC      string               `json:"pc"`
	Current string               `json:"current"`
	Next    string               `json:"next"`
	X19     string               `json:"x19"`
	Regs    map[string]string    `json:"regs"`
	Ctx     map[string]string    `json:"ctx"`
	Derived map[string]string    `json:"derived,omitempty"`
	Mem     map[string]string    `json:"mem,omitempty"`
	Diff    map[string][2]string `json:"diff,omitempty"`
}

type vmRecordWrite struct {
	Seq     uint64            `json:"seq"`
	Event   uint64            `json:"event,omitempty"`
	Addr    string            `json:"addr"`
	Base    string            `json:"base"`
	Size    int               `json:"size"`
	Value   string            `json:"value"`
	PC      string            `json:"pc"`
	Handler string            `json:"handler,omitempty"`
	Type    string            `json:"type,omitempty"`
	Raw     string            `json:"raw,omitempty"`
	Regs    map[string]string `json:"regs,omitempty"`
	CtxHits map[string]string `json:"ctxHits,omitempty"`
	Deref   map[string]string `json:"deref,omitempty"`
}

var vmEventSeq uint64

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

type vmWatchTraceRecord struct {
	Seq     uint64            `json:"seq"`
	Event   uint64            `json:"event,omitempty"`
	Addr    string            `json:"addr"`
	Size    int               `json:"size"`
	Value   string            `json:"value"`
	PC      string            `json:"pc"`
	Watch   string            `json:"watch"`
	Range   [2]string         `json:"range"`
	Regs    map[string]string `json:"regs,omitempty"`
	Before  string            `json:"before,omitempty"`
	After   string            `json:"after,omitempty"`
	Overlap string            `json:"overlap,omitempty"`
	BaseOff string            `json:"baseOff,omitempty"`
}

type vmWatchRange struct {
	name  string
	base  uint64
	start uint64
	end   uint64
}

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

func runSign(ctx context.Context, cfg *config.Config, protocol config.Protocol, input smokeInput, mode string, controls profile.RuntimeControls, trace *tracejson.Sink) (signJSON, error) {
	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot:   "..",
		Config:     cfg,
		Engine:     "unicorn",
		Verbose:    controls.Verbose,
		Epoch:      input.Epoch,
		RandomSeed: input.RandomSeed,
		UID:        input.UID,
		PID:        controls.PID,
		PPID:       controls.PPID,
		InitSlices: smokeThreadSlices(mode, "QSIGN_INIT_THREAD_SLICES", 0),
		PreSlices:  smokeThreadSlices(mode, "QSIGN_PRE_SIGN_THREAD_SLICES", 0),
		PostSlices: smokeThreadSlices(mode, "QSIGN_POST_SIGN_THREAD_SLICES", 0),
		Trace:      trace,
	})
	if err != nil {
		return signJSON{}, fmt.Errorf("create manager: %w", err)
	}
	defer manager.Close()

	sess, err := manager.Fetch(ctx, input.Env(protocol), protocol.Version)
	if err != nil {
		return signJSON{}, fmt.Errorf("create session: %w", err)
	}
	if sess.Runtime != nil {
		stopTraceHooks, err := installSmokeTraceHooks(sess.Runtime)
		if err != nil {
			return signJSON{}, fmt.Errorf("install trace hooks: %w", err)
		}
		defer stopTraceHooks()
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("QSIGN_BLOCK_URANDOM_BEFORE_SIGN")), "true") && sess.Runtime != nil {
		sess.Runtime.BlockUrandom()
	}
	req, err := input.SignRequest()
	if err != nil {
		return signJSON{}, fmt.Errorf("build sign request: %w", err)
	}
	result, err := sess.Sign(ctx, req)
	if err != nil {
		return signJSON{}, err
	}
	packets := sess.Packets()
	globals := sess.Globals()
	out := signJSON{
		Input: input,
		OK:    true,
		Result: signResult{
			Sign:            hex.EncodeToString(result.Sign),
			Extra:           hex.EncodeToString(result.Extra),
			Token:           hex.EncodeToString(result.Token),
			HasNonEmptyPart: result.HasNonEmptyPart(),
		},
		Packets: make([]packetJSON, len(packets)),
	}
	if detection, ok := globals["Detection"]; ok {
		out.Debug.Detection = detection
		out.Debug.DetectionSummary = summarizeDetection(detection)
	}
	if source, ok := globals["Detection.source"].(string); ok {
		out.Debug.DetectionSource = source
	}
	if inputHex, ok := globals["FEBound.transform.inputHex"].(string); ok {
		out.Debug.FEBoundTransformInput = inputHex
		out.Debug.FEBoundTransformInputSummary = summarizeHex(inputHex, 96)
	}
	if reads, ok := globals["RandomReads"]; ok {
		out.Debug.RandomReads = reads
	}
	if summary := summarizeGlobalBytes(globals["est_data"], 96); summary != nil {
		out.Debug.EstDataSummary = summary
	}
	for i, packet := range packets {
		out.Packets[i] = packetJSON{
			Cmd:        packet.Cmd,
			DataHex:    packet.DataHex,
			CallbackID: packet.CallbackID,
		}
	}
	return out, nil
}

func runBytesMode(ctx context.Context, cfg *config.Config, protocol config.Protocol, input smokeInput, mode string, controls profile.RuntimeControls) (bytesJSON, error) {
	manager, err := session.NewManager(session.ManagerOptions{
		RepoRoot:   "..",
		Config:     cfg,
		Engine:     "unicorn",
		Verbose:    controls.Verbose,
		Epoch:      input.Epoch,
		RandomSeed: input.RandomSeed,
		UID:        input.UID,
		PID:        controls.PID,
		PPID:       controls.PPID,
		InitSlices: smokeThreadSlices(mode, "QSIGN_INIT_THREAD_SLICES", 0),
		PreSlices:  smokeThreadSlices(mode, "QSIGN_PRE_SIGN_THREAD_SLICES", 0),
		PostSlices: smokeThreadSlices(mode, "QSIGN_POST_SIGN_THREAD_SLICES", 0),
	})
	if err != nil {
		return bytesJSON{}, fmt.Errorf("create manager: %w", err)
	}
	defer manager.Close()

	sess, err := manager.Fetch(ctx, input.Env(protocol), protocol.Version)
	if err != nil {
		return bytesJSON{}, fmt.Errorf("create session: %w", err)
	}

	salt, err := hex.DecodeString(input.BufferHex)
	if err != nil {
		return bytesJSON{}, fmt.Errorf("decode salt: %w", err)
	}
	var result []byte
	switch mode {
	case "energy-json":
		result, err = sess.Energy(ctx, qq.EnergyRequest{Data: input.Cmd, Salt: salt})
	case "est-json":
		result, err = sess.GetEst(ctx)
	case "xwdebug-json":
		result, err = sess.GetXwDebugID(ctx, input.SignUIN)
	case "bytedata-json":
		result, err = sess.ByteData(ctx, qq.ByteDataRequest{
			UIN:  input.SignUIN,
			Data: input.Cmd,
			Salt: salt,
			GUID: input.GUID,
		})
	default:
		err = fmt.Errorf("unsupported bytes mode %q", mode)
	}
	if err != nil {
		return bytesJSON{}, err
	}
	var estInfo string
	var estInfoMatchesResult *bool
	if mode == "est-json" {
		estInfo, err = sess.EstInfo(ctx)
		if err != nil {
			return bytesJSON{}, err
		}
		match := estInfo == base64.StdEncoding.EncodeToString(result)
		estInfoMatchesResult = &match
	}
	out := bytesJSON{
		Input: input,
		OK:    true,
		Mode:  strings.TrimSuffix(mode, "-json"),
		Result: byteResult{
			Hex:    hex.EncodeToString(result),
			Length: len(result),
		},
	}
	globals := sess.Globals()
	if detection, ok := globals["Detection"]; ok {
		out.Debug.Detection = detection
		out.Debug.DetectionSummary = summarizeDetection(detection)
	}
	if source, ok := globals["Detection.source"].(string); ok {
		out.Debug.DetectionSource = source
	}
	if inputHex, ok := globals["FEBound.transform.inputHex"].(string); ok {
		out.Debug.FEBoundTransformInput = inputHex
		out.Debug.FEBoundTransformInputSummary = summarizeHex(inputHex, 96)
	}
	if reads, ok := globals["RandomReads"]; ok {
		out.Debug.RandomReads = reads
	}
	if summary := summarizeGlobalBytes(globals["est_data"], 96); summary != nil {
		out.Debug.EstDataSummary = summary
	}
	out.Debug.EstInfo = estInfo
	out.Debug.EstInfoMatchesResult = estInfoMatchesResult
	return out, nil
}

func compareWithBaseline(output signJSON, path string) (*comparison, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var baseline baselineCompare
	if err := json.Unmarshal(data, &baseline); err != nil {
		return nil, err
	}
	baselineDetection := canonicalJSON(baseline.Detection)
	outputDetection := canonicalJSON(output.Debug.Detection)
	detectionDiffs := compareDetectionFields(baseline.Detection, output.Debug.Detection)
	packetDiffs := comparePackets(baseline.Packets, output.Packets)
	detectionMaskMatches := detectionMaskFieldsMatch(baseline.Detection, output.Debug.Detection)
	matches := map[string]bool{
		"version":     output.Input.Version == baseline.Input.Version,
		"qua":         output.Input.Qua == baseline.Input.Qua,
		"sign":        output.Result.Sign == baseline.Result.Sign,
		"extra":       output.Result.Extra == baseline.Result.Extra,
		"token":       output.Result.Token == baseline.Result.Token,
		"packetCount": len(output.Packets) == len(baseline.Packets),
		"detection":   detectionMaskMatches,
		"packets":     packetsMatch(packetDiffs),
	}
	differences := make(map[string][2]string)
	if !matches["sign"] {
		differences["sign"] = [2]string{baseline.Result.Sign, output.Result.Sign}
	}
	if !matches["extra"] {
		differences["extra"] = [2]string{baseline.Result.Extra, output.Result.Extra}
	}
	if !matches["token"] {
		differences["token"] = [2]string{baseline.Result.Token, output.Result.Token}
	}
	if !matches["packetCount"] {
		differences["packetCount"] = [2]string{fmt.Sprintf("%d", len(baseline.Packets)), fmt.Sprintf("%d", len(output.Packets))}
	}
	if !matches["packets"] {
		differences["packets"] = [2]string{"see compare.packetDiffs", "see compare.packetDiffs"}
	}
	detectionFieldDiffs := map[string]detectionFieldDiff(nil)
	if !matches["detection"] {
		differences["detection"] = [2]string{baselineDetection, outputDetection}
		detectionFieldDiffs = summarizeDetectionFieldDiffs(detectionDiffs)
	}
	notes := []string{}
	if baseline.Metadata == nil || (baseline.Metadata.GeneratedAtEpochMillis == 0 && baseline.Metadata.GeneratedAtISO8601 == "") {
		notes = append(notes, "baseline generation timestamp is unavailable; regenerate the Kotlin baseline with metadata to trace exact run time")
	}
	if !matches["sign"] {
		if output.Input.Epoch != 0 {
			notes = append(notes, "sign differs with guest clock pinned; remaining parity work is matching Kotlin baseline time/random/detection inputs")
		} else {
			notes = append(notes, "sign differs; compare-baseline can use QSIGN_EPOCH to pin guest clock and separate time variance from remaining parity work")
		}
	}
	if matches["extra"] && matches["token"] && matches["packetCount"] {
		notes = append(notes, "stable fields match: extra, token, and packet count")
	}
	if !matches["packets"] {
		if output.Input.RandomSeed != "" {
			notes = append(notes, fmt.Sprintf("packet bodies differ with QSIGN_RANDOM_SEED=%q; Go /dev/urandom stream is pinned for this run", output.Input.RandomSeed))
		} else {
			notes = append(notes, "packet bodies differ; default /dev/urandom is unpinned, compare-baseline can use QSIGN_RANDOM_SEED to pin it")
		}
		if count := randomReadCount(output.Debug.RandomReads); count > 0 {
			notes = append(notes, fmt.Sprintf("Go /dev/urandom reads observed: %d", count))
		}
	}
	if !matches["detection"] && output.Debug.DetectionSource != "" {
		notes = append(notes, fmt.Sprintf("Go detection captured from %s", output.Debug.DetectionSource))
	}
	return &comparison{
		BaselinePath:        path,
		Matches:             matches,
		Notes:               notes,
		PacketDiffs:         packetDiffs,
		DetectionDiffs:      detectionDiffs,
		DetectionFieldDiffs: detectionFieldDiffs,
		Baseline:            &baseline,
		Differences:         differences,
	}, nil
}

func compareDetectionFields(baseline, output any) map[string][2]string {
	baselineFields := detectionFields(baseline)
	outputFields := detectionFields(output)
	if len(baselineFields) == 0 && len(outputFields) == 0 {
		return nil
	}
	keys := []string{"type", "checkVal", "xorVal", "maskVal", "bitVal"}
	diffs := make(map[string][2]string)
	for _, key := range keys {
		b, bok := baselineFields[key]
		o, ook := outputFields[key]
		if !bok && !ook {
			continue
		}
		if b != o {
			diffs[key] = [2]string{b, o}
		}
	}
	if len(diffs) == 0 {
		return nil
	}
	return diffs
}

func detectionMaskFieldsMatch(baseline, output any) bool {
	baselineFields := detectionFields(baseline)
	outputFields := detectionFields(output)
	if len(baselineFields) == 0 || len(outputFields) == 0 {
		return len(baselineFields) == 0 && len(outputFields) == 0
	}
	for _, key := range []string{"maskVal", "bitVal"} {
		if baselineFields[key] != outputFields[key] {
			return false
		}
	}
	return true
}

func detectionFields(value any) map[string]string {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	fields := make(map[string]string, len(raw))
	for key, value := range raw {
		switch typed := value.(type) {
		case string:
			fields[key] = typed
		case nil:
			fields[key] = "null"
		default:
			fields[key] = canonicalJSON(typed)
		}
	}
	return fields
}

func summarizeDetection(value any) *detectionSummary {
	fields := detectionFields(value)
	if len(fields) == 0 {
		return nil
	}
	checkVal := fields["checkVal"]
	data, err := hex.DecodeString(checkVal)
	if err != nil || len(data) == 0 {
		return nil
	}
	summary := &detectionSummary{
		CheckValByteLength: len(data),
		MemcpyKey:          int(data[0] & 0x0f),
		MemcpyIndex:        int(data[0]>>4) + 5,
		CheckValPrefix:     prefix(checkVal, 96),
		MaskVal:            fields["maskVal"],
		BitVal:             fields["bitVal"],
	}
	if len(data) >= 3 {
		summary.FeatureSuffix = hex.EncodeToString(data[len(data)-3:])
	}
	if summary.MemcpyIndex >= 0 && summary.MemcpyIndex+14 <= len(data) {
		interval := append([]byte(nil), data...)
		for i := range interval {
			interval[i] ^= byte(summary.MemcpyKey)
		}
		summary.ExtractedHex = hex.EncodeToString(interval[summary.MemcpyIndex : summary.MemcpyIndex+14])
	}
	return summary
}

func summarizeDetectionFieldDiffs(diffs map[string][2]string) map[string]detectionFieldDiff {
	if len(diffs) == 0 {
		return nil
	}
	summaries := make(map[string]detectionFieldDiff, len(diffs))
	for key, pair := range diffs {
		summaries[key] = summarizeDetectionFieldDiff(pair[0], pair[1])
	}
	return summaries
}

func summarizeDetectionFieldDiff(baseline, output string) detectionFieldDiff {
	baselineBytes, baselineHex := decodeEvenHex(baseline)
	outputBytes, outputHex := decodeEvenHex(output)
	diff := detectionFieldDiff{
		BaselineLength: len(baseline),
		OutputLength:   len(output),
		FirstDiffChar:  firstDiffChar(baseline, output),
		BaselineSHA256: sha256Hex(baseline),
		OutputSHA256:   sha256Hex(output),
		BaselinePrefix: prefix(baseline, 96),
		OutputPrefix:   prefix(output, 96),
		BaselineHex:    baselineHex,
		OutputHex:      outputHex,
	}
	if baselineHex {
		diff.BaselineByteLength = len(baselineBytes)
	}
	if outputHex {
		diff.OutputByteLength = len(outputBytes)
	}
	if baselineHex && outputHex {
		firstByte := firstDiffByte(baseline, output)
		diff.FirstDiffByte = &firstByte
	}
	return diff
}

func decodeEvenHex(value string) ([]byte, bool) {
	if value == "" || len(value)%2 != 0 {
		return nil, false
	}
	bytes, err := hex.DecodeString(value)
	if err != nil {
		return nil, false
	}
	return bytes, true
}

func comparePackets(baseline []packetJSON, output []packetJSON) []packetDiff {
	n := len(baseline)
	if len(output) > n {
		n = len(output)
	}
	diffs := make([]packetDiff, 0, n)
	for i := 0; i < n; i++ {
		var b, o packetJSON
		if i < len(baseline) {
			b = baseline[i]
		}
		if i < len(output) {
			o = output[i]
		}
		diff := packetDiff{
			Index:              i,
			CmdMatches:         b.Cmd == o.Cmd,
			CallbackIDMatches:  b.CallbackID == o.CallbackID,
			DataMatches:        b.DataHex == o.DataHex,
			BaselineDataLength: hexByteLen(b.DataHex),
			OutputDataLength:   hexByteLen(o.DataHex),
			FirstDataDiffByte:  firstDiffByte(b.DataHex, o.DataHex),
			BaselineDataSHA256: sha256HexBytes(b.DataHex),
			OutputDataSHA256:   sha256HexBytes(o.DataHex),
			BaselineDataPrefix: prefix(b.DataHex, 96),
			OutputDataPrefix:   prefix(o.DataHex, 96),
		}
		if !diff.CmdMatches || !diff.CallbackIDMatches || !diff.DataMatches {
			diffs = append(diffs, diff)
		}
	}
	return diffs
}

func packetsMatch(diffs []packetDiff) bool {
	return len(diffs) == 0
}

func randomReadCount(value any) int {
	switch typed := value.(type) {
	case []runtime.RandomRead:
		return len(typed)
	case []any:
		return len(typed)
	default:
		return 0
	}
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func sha256HexBytes(value string) string {
	data, err := hex.DecodeString(value)
	if err != nil {
		return sha256Hex(value)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func summarizeHex(value string, prefixSize int) *hexSummary {
	bytes, err := hex.DecodeString(value)
	if err != nil {
		return &hexSummary{
			ByteLength: hexByteLen(value),
			SHA256:     sha256Hex(value),
			PrefixHex:  prefix(value, prefixSize),
		}
	}
	sum := sha256.Sum256(bytes)
	return &hexSummary{
		ByteLength: len(bytes),
		SHA256:     hex.EncodeToString(sum[:]),
		PrefixHex:  prefix(value, prefixSize),
	}
}

func summarizeGlobalBytes(value any, prefixSize int) *hexSummary {
	switch typed := value.(type) {
	case []byte:
		return summarizeBytes(typed, prefixSize)
	case *dvm.Object:
		if typed != nil {
			if data, ok := typed.Value.([]byte); ok {
				return summarizeBytes(data, prefixSize)
			}
		}
		return nil
	default:
		return nil
	}
}

func summarizeBytes(data []byte, prefixSize int) *hexSummary {
	sum := sha256.Sum256(data)
	hexValue := hex.EncodeToString(data)
	return &hexSummary{
		ByteLength: len(data),
		SHA256:     hex.EncodeToString(sum[:]),
		PrefixHex:  prefix(hexValue, prefixSize),
	}
}

func hexByteLen(value string) int {
	return len(value) / 2
}

func firstDiffByte(left, right string) int {
	n := len(left)
	if len(right) < n {
		n = len(right)
	}
	for i := 0; i < n; i += 2 {
		end := i + 2
		if end > n {
			end = n
		}
		if left[i:end] != right[i:end] {
			return i / 2
		}
	}
	if len(left) != len(right) {
		return n / 2
	}
	return -1
}

func firstDiffChar(left, right string) int {
	n := len(left)
	if len(right) < n {
		n = len(right)
	}
	for i := 0; i < n; i++ {
		if left[i] != right[i] {
			return i
		}
	}
	if len(left) != len(right) {
		return n
	}
	return -1
}

func prefix(value string, size int) string {
	if len(value) <= size {
		return value
	}
	return value[:size]
}

func canonicalJSON(value any) string {
	if value == nil {
		return "null"
	}
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprintf("%v", value)
	}
	return string(data)
}
