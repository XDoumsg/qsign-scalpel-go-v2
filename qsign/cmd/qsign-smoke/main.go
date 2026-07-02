package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/sisi0318/gonidbg/emulator"
	"io"
	"os"
	"path/filepath"
	"qsign/internal/config"
	"qsign/internal/profile"
	"qsign/internal/runtime"
	"qsign/internal/tracejson"
	"strconv"
	"strings"
)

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
