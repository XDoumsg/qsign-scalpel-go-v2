package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"qsign/internal/channel"
	"qsign/internal/env"
	"qsign/internal/tracejson"
	"strings"
	"testing"
	"time"
)

func TestProcessHelper(t *testing.T) {
	mode := os.Getenv("QSIGN_TEST_WORKER")
	if mode == "" {
		return
	}
	in, out := os.NewFile(3, "request"), os.NewFile(4, "response")
	defer in.Close()
	defer out.Close()
	scanner := processScanner(in)
	for {
		var req processRequest
		if err := readProcessFrame(scanner, &req); err != nil {
			return
		}
		if (mode == "init-hang" && req.Method == "init") || req.Method == "hang" {
			_, _ = io.Copy(io.Discard, in)
			return
		}
		if req.Method == "exit" {
			os.Exit(0)
		}
		if req.Method == "malformed" {
			_, _ = out.Write([]byte("not json\n"))
			return
		}
		if req.Method == "delay" {
			time.Sleep(120 * time.Millisecond)
		}
		fmt.Fprintln(os.Stdout, "native stdout does not belong to protocol")
		response := processResponse{Result: req.Args}
		if req.Method == "init" {
			response.Result = json.RawMessage("null")
		}
		if req.Method == "error" {
			response.Error = "native error"
		}
		if err := writeProcessFrame(out, response); err != nil {
			return
		}
	}
}

func helperCommand(mode string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessHelper$")
	cmd.Env = append(os.Environ(), "QSIGN_TEST_WORKER="+mode)
	return cmd
}
func helperRuntime(t *testing.T) *processRuntime {
	t.Helper()
	p, err := startProcessRuntime(context.Background(), Options{}, helperCommand("echo"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestProcessRoundTrip(t *testing.T) {
	p := helperRuntime(t)
	if p.PID() <= 0 || p.Dead() {
		t.Fatal("worker not alive")
	}
	var got []byte
	want := []byte{0, 255, 1, 42}
	if err := p.Call(context.Background(), "echo", want, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if err := p.Call(context.Background(), "error", nil, nil); err == nil || err.Error() != "native error" {
		t.Fatalf("error: %v", err)
	}
	if p.Dead() {
		t.Fatal("application error killed worker")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if !p.Dead() {
		t.Fatal("closed worker alive")
	}
	if err := p.Call(context.Background(), "echo", nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed call: %v", err)
	}
}

func TestProcessCancellationKillsAndReaps(t *testing.T) {
	p := helperRuntime(t)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if err := p.Call(ctx, "hang", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancel: %v", err)
	}
	if !p.Dead() {
		t.Fatal("canceled worker alive")
	}
	select {
	case <-p.done:
	default:
		t.Fatal("worker not reaped")
	}
	if p.cmd.ProcessState == nil {
		t.Fatal("missing process state")
	}
	if err := p.Call(context.Background(), "echo", nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("dead call: %v", err)
	}
}

func TestProcessQueueCancellationDoesNotKill(t *testing.T) {
	p := helperRuntime(t)
	// Hold the same gate a running exchange uses, deterministically testing waiting.
	p.serial <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := p.Call(ctx, "hang", nil, nil)
	<-p.serial
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait: %v", err)
	}
	if p.Dead() {
		t.Fatal("queued cancellation killed worker")
	}
	if err := p.Call(context.Background(), "echo", nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestProcessConcurrentCalls(t *testing.T) {
	p := helperRuntime(t)
	errs := make(chan error, 8)
	for i := 0; i < cap(errs); i++ {
		go func(n int) {
			var got int
			err := p.Call(context.Background(), "echo", n, &got)
			if err == nil && got != n {
				err = fmt.Errorf("response crossed: %d != %d", got, n)
			}
			errs <- err
		}(i)
	}
	for i := 0; i < cap(errs); i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

func TestProcessBrokenTransport(t *testing.T) {
	for _, method := range []string{"exit", "malformed"} {
		t.Run(method, func(t *testing.T) {
			p := helperRuntime(t)
			if err := p.Call(context.Background(), method, nil, nil); err == nil {
				t.Fatal("expected transport error")
			}
			if !p.Dead() {
				t.Fatal("broken worker alive")
			}
		})
	}
}

func TestProcessInitCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	cmd := helperCommand("init-hang")
	p, err := startProcessRuntime(ctx, Options{}, cmd)
	if p != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("init: %v %v", p, err)
	}
	if cmd.ProcessState == nil {
		t.Fatal("init failure did not reap process")
	}
}

func TestProcessFrameLimit(t *testing.T) {
	var buf bytes.Buffer
	if err := writeProcessFrame(&buf, strings.Repeat("x", processMaxFrame)); err == nil {
		t.Fatal("oversized write accepted")
	}
	if buf.Len() != 0 {
		t.Fatal("partial oversized frame written")
	}
	var value any
	if err := readProcessFrame(processScanner(strings.NewReader(strings.Repeat("x", processMaxFrame+1)+"\n")), &value); err == nil {
		t.Fatal("oversized read accepted")
	}
	p := helperRuntime(t)
	if err := p.Call(context.Background(), "echo", strings.Repeat("x", processMaxFrame), nil); err == nil {
		t.Fatal("oversized request accepted")
	}
	if p.Dead() {
		t.Fatal("local frame rejection killed worker")
	}
}

func TestProcessWireOptionsExcludesTrace(t *testing.T) {
	opts := Options{RepoRoot: "root", Engine: "hypervisor", UID: 123, Trace: &tracejson.Sink{}}
	data, err := json.Marshal(wireOptions{processOptionsAlias: processOptionsAlias(opts)})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("Trace")) {
		t.Fatalf("trace serialized: %s", data)
	}
	var got wireOptions
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.UID != 123 || got.RepoRoot != "root" {
		t.Fatalf("options lost: %+v", got)
	}
}

func TestProcessWorkerDispatchAndEOF(t *testing.T) {
	var requests, responses bytes.Buffer
	for _, req := range []processRequest{
		{Method: "init", Args: json.RawMessage(`{"Engine":"unicorn","UID":42}`)},
		{Method: "SetPackets", Args: json.RawMessage(`[{"Cmd":"test"}]`)},
		{Method: "Packets", Args: json.RawMessage(`null`)},
		{Method: "ClearPackets", Args: json.RawMessage(`null`)},
		{Method: "Packets", Args: json.RawMessage(`null`)},
		{Method: "init", Args: json.RawMessage(`{}`)},
		{Method: "unknown", Args: json.RawMessage(`null`)},
	} {
		if err := writeProcessFrame(&requests, req); err != nil {
			t.Fatal(err)
		}
	}
	var created *Session
	err := serveProcessWorker(&requests, &responses, func(ctx context.Context, opts Options) (*Session, error) {
		if opts.Engine != "hypervisor" || opts.UID != 42 {
			t.Fatalf("options: %+v", opts)
		}
		created = NewSkeleton(env.Data{})
		return created, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !created.closed.Load() {
		t.Fatal("EOF did not close session")
	}
	scanner := processScanner(&responses)
	for i := 0; i < 7; i++ {
		var response processResponse
		if err := readProcessFrame(scanner, &response); err != nil {
			t.Fatal(err)
		}
		if i >= 5 {
			if response.Error == "" {
				t.Fatal("missing dispatcher error")
			}
			continue
		}
		if response.Error != "" {
			t.Fatal(response.Error)
		}
		if i == 2 || i == 4 {
			var packets []channel.SsoPacket
			if err := json.Unmarshal(response.Result, &packets); err != nil {
				t.Fatal(err)
			}
			if i == 2 && (len(packets) != 1 || packets[0].Cmd != "test") {
				t.Fatalf("packets: %+v", packets)
			}
			if i == 4 && len(packets) != 0 {
				t.Fatal("packets not cleared")
			}
		}
	}
}
