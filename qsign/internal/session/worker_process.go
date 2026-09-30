package session

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"qsign/internal/channel"
	"qsign/internal/env"
	"qsign/internal/qq"
	"qsign/internal/sign"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const hypervisorWorkerMode = "--qsign-hypervisor-worker"
const processMaxFrame = 16 << 20
const processInitTimeout = 60 * time.Second

// New must check this before routing Hypervisor sessions into a process.
var hypervisorWorkerChild bool

// Embedding an alias preserves all Options fields while excluding the local sink.
type processOptionsAlias Options
type wireOptions struct {
	processOptionsAlias
	Trace any `json:"Trace,omitempty"`
}

func init() {
	if len(os.Args) != 2 || os.Args[1] != hypervisorWorkerMode {
		return
	}
	hypervisorWorkerChild = true
	// Native calls can block the protocol loop indefinitely. Independently
	// watch reparenting so a crashed supervisor cannot leave an orphan VM.
	parentPID := os.Getppid()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if os.Getppid() != parentPID || parentPID == 1 {
				os.Exit(1)
			}
		}
	}()
	in, out := os.NewFile(3, "qsign-worker-request"), os.NewFile(4, "qsign-worker-response")
	if in == nil || out == nil {
		os.Exit(2)
	}
	err := serveProcessWorker(in, out, New)
	_ = in.Close()
	_ = out.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, "qsign hypervisor worker:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

type processRequest struct {
	Method string
	Args   json.RawMessage
}
type processResponse struct {
	Result json.RawMessage
	Error  string
}

type processRuntime struct {
	cmd       *exec.Cmd
	input     *os.File
	output    *os.File
	scanner   *bufio.Scanner
	serial    chan struct{}
	done      chan struct{}
	dead      atomic.Bool
	closeOnce sync.Once
}

func processScanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), processMaxFrame+1)
	return s
}

func readProcessFrame(s *bufio.Scanner, target any) error {
	if !s.Scan() {
		if err := s.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	if len(s.Bytes()) > processMaxFrame {
		return errors.New("worker frame exceeds size limit")
	}
	return json.Unmarshal(s.Bytes(), target)
}

func writeProcessFrame(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > processMaxFrame {
		return errors.New("worker frame exceeds size limit")
	}
	data = append(data, '\n')
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func newProcessRuntime(ctx context.Context, opts Options) (*processRuntime, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(executable, hypervisorWorkerMode)
	// An inherited engine selection must never change the worker's backend.
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GONIDBG_ENGINE=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "GONIDBG_ENGINE=hypervisor")
	return startProcessRuntime(ctx, opts, cmd)
}

// startProcessRuntime is also the seam for helper-process transport tests.
func startProcessRuntime(ctx context.Context, opts Options, cmd *exec.Cmd) (*processRuntime, error) {
	ctx, cancel := context.WithTimeout(ctx, processInitTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	childInput, input, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	output, childOutput, err := os.Pipe()
	if err != nil {
		_ = childInput.Close()
		_ = input.Close()
		return nil, err
	}
	cmd.ExtraFiles = []*os.File{childInput, childOutput}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	err = cmd.Start()
	_ = childInput.Close()
	_ = childOutput.Close()
	if err != nil {
		_ = input.Close()
		_ = output.Close()
		return nil, err
	}
	p := &processRuntime{cmd: cmd, input: input, output: output, scanner: processScanner(output), serial: make(chan struct{}, 1), done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		p.dead.Store(true)
		p.closeFiles()
		close(p.done)
	}()
	opts.Trace = nil
	opts.Engine = "hypervisor"
	if err := p.Call(ctx, "init", wireOptions{processOptionsAlias: processOptionsAlias(opts)}, nil); err != nil {
		p.killAndWait()
		return nil, fmt.Errorf("initialize hypervisor worker: %w", err)
	}
	return p, nil
}

func (p *processRuntime) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}
func (p *processRuntime) Dead() bool { return p == nil || p.dead.Load() }

func (p *processRuntime) closeFiles() {
	p.closeOnce.Do(func() { _ = p.input.Close(); _ = p.output.Close() })
}
func (p *processRuntime) killAndWait() {
	p.dead.Store(true)
	_ = p.cmd.Process.Kill()
	p.closeFiles()
	<-p.done
}

// Close lets an idle worker observe EOF and close its session, but bounds shutdown
// even when native execution is stuck. No request is retried after process death.
func (p *processRuntime) Close() error {
	if p == nil {
		return nil
	}
	p.dead.Store(true)
	_ = p.input.Close()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-p.done:
		p.closeFiles()
	case <-timer.C:
		p.killAndWait()
	}
	return nil
}

func (p *processRuntime) Call(ctx context.Context, method string, args any, result any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Dead() {
		return ErrClosed
	}
	select {
	case p.serial <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		return ErrClosed
	}
	defer func() { <-p.serial }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Dead() {
		return ErrClosed
	}
	data, err := json.Marshal(args)
	if err != nil {
		return err
	}
	// Validate before sending so a local encoding failure cannot poison the stream.
	request := processRequest{Method: method, Args: data}
	encoded, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if len(encoded) > processMaxFrame {
		return errors.New("worker frame exceeds size limit")
	}
	type exchangeResult struct {
		response processResponse
		err      error
	}
	finished := make(chan exchangeResult, 1)
	go func() {
		var response processResponse
		err := writeProcessFrame(p.input, request)
		if err == nil {
			err = readProcessFrame(p.scanner, &response)
		}
		finished <- exchangeResult{response, err}
	}()
	select {
	case <-ctx.Done():
		p.killAndWait()
		<-finished
		return ctx.Err()
	case got := <-finished:
		if err := ctx.Err(); err != nil {
			p.killAndWait()
			return err
		}
		if got.err != nil {
			p.killAndWait()
			return fmt.Errorf("hypervisor worker transport: %w", got.err)
		}
		if got.response.Error != "" {
			return errors.New(got.response.Error)
		}
		if result != nil {
			if err := json.Unmarshal(got.response.Result, result); err != nil {
				p.killAndWait()
				return fmt.Errorf("decode worker result: %w", err)
			}
		}
		return nil
	}
}

func serveProcessWorker(in io.Reader, out io.Writer, create func(context.Context, Options) (*Session, error)) error {
	return serveManagedWorker(in, out, create, workerIdleDuration)
}

func workerIdleDuration(opts Options) time.Duration {
	if opts.Config == nil || opts.Config.SessionIdleTimeoutSeconds <= 0 {
		return 0
	}
	return time.Duration(opts.Config.SessionIdleTimeoutSeconds) * time.Second
}

// The worker owns its session lease. Only this loop dispatches requests or
// destroys the Session; expiration never races native execution.
func serveManagedWorker(in io.Reader, out io.Writer, create func(context.Context, Options) (*Session, error), idleFor func(Options) time.Duration) error {
	type incoming struct {
		request processRequest
		err     error
	}
	requests := make(chan incoming)
	stopReader := make(chan struct{})
	defer close(stopReader)
	if closer, ok := in.(io.Closer); ok {
		defer closer.Close()
	}
	go func() {
		scanner := processScanner(in)
		for {
			var req processRequest
			err := readProcessFrame(scanner, &req)
			select {
			case requests <- incoming{req, err}:
			case <-stopReader:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	var idle time.Duration
	var s *Session
	defer func() {
		if s != nil {
			_ = s.Close()
		}
	}()
	for {
		var timer *time.Timer
		var expired <-chan time.Time
		if s != nil && idle > 0 {
			timer = time.NewTimer(idle)
			expired = timer.C
		}
		var next incoming
		select {
		case next = <-requests:
			if timer != nil {
				timer.Stop()
			}
		case <-expired:
			return nil // deferred Close runs on this same serial executor
		}
		if next.err != nil {
			if errors.Is(next.err, io.EOF) {
				return nil
			}
			return next.err
		}
		req := next.request
		var result any
		var err error
		if req.Method == "init" {
			if s != nil {
				err = errors.New("worker session already initialized")
			} else {
				var opts wireOptions
				err = json.Unmarshal(req.Args, &opts)
				if err == nil {
					options := Options(opts.processOptionsAlias)
					options.Trace = nil
					options.Engine = "hypervisor"
					s, err = create(context.Background(), options)
					idle = idleFor(options)
				}
			}
		} else if s == nil {
			err = errors.New("worker session is not initialized")
		} else {
			result, err = dispatchProcessRequest(context.Background(), s, req)
		}
		response := processResponse{}
		if err == nil {
			response.Result, err = json.Marshal(result)
		}
		if err != nil {
			response.Error = err.Error()
		}
		if err := writeProcessFrame(out, response); err != nil {
			return err
		}
	}
}

func processArg[T any](raw json.RawMessage, call func(T) (any, error)) (any, error) {
	var arg T
	if err := json.Unmarshal(raw, &arg); err != nil {
		return nil, err
	}
	return call(arg)
}

func dispatchProcessRequest(ctx context.Context, s *Session, req processRequest) (any, error) {
	switch req.Method {
	case "Sign":
		return processArg(req.Args, func(v sign.Request) (any, error) { return s.Sign(ctx, v) })
	case "SetEnv":
		return processArg(req.Args, func(v env.Data) (any, error) { return nil, s.SetEnv(ctx, v) })
	case "Energy":
		return processArg(req.Args, func(v qq.EnergyRequest) (any, error) { return s.Energy(ctx, v) })
	case "RequestToken":
		return nil, s.RequestToken(ctx)
	case "InitSafeMode":
		return processArg(req.Args, func(v bool) (any, error) { return nil, s.InitSafeMode(ctx, v) })
	case "DispatchEvent":
		return processArg(req.Args, func(v struct{ Cmd, UIN string }) (any, error) { return nil, s.DispatchEvent(ctx, v.Cmd, v.UIN) })
	case "SetChannelProxy":
		return nil, s.SetChannelProxy(ctx)
	case "SetCmdWhiteListChangeCallback":
		return nil, s.SetCmdWhiteListChangeCallback(ctx)
	case "InitDtnLog":
		return nil, s.InitDtnLog(ctx)
	case "InitDtnContext":
		return nil, s.InitDtnContext(ctx)
	case "InitDtnUin":
		return processArg(req.Args, func(v string) (any, error) { return nil, s.InitDtnUin(ctx, v) })
	case "QSecDoSomething":
		return nil, s.QSecDoSomething(ctx)
	case "InitReport":
		return nil, s.InitReport(ctx)
	case "OnNativeReceive":
		return processArg(req.Args, func(v struct {
			Cmd        string
			Data       []byte
			CallbackID int64
		}) (any, error) {
			return nil, s.OnNativeReceive(ctx, v.Cmd, v.Data, v.CallbackID)
		})
	case "CmdWhiteList":
		return s.CmdWhiteList(ctx)
	case "GetEst":
		return s.GetEst(ctx)
	case "EstInfo":
		return s.EstInfo(ctx)
	case "GetXwDebugID":
		return processArg(req.Args, func(v string) (any, error) { return s.GetXwDebugID(ctx, v) })
	case "ByteData":
		return processArg(req.Args, func(v qq.ByteDataRequest) (any, error) { return s.ByteData(ctx, v) })
	case "Packets":
		return s.Packets(), nil
	case "ClearPackets":
		s.ClearPackets()
		return nil, nil
	case "SetPackets":
		return processArg(req.Args, func(v []channel.SsoPacket) (any, error) { s.SetPackets(v); return nil, nil })
	case "Globals":
		return s.Globals(), nil
	default:
		return nil, fmt.Errorf("unknown worker method %q", req.Method)
	}
}
