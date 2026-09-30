package session

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"qsign/internal/env"
	"qsign/internal/jni"
	"qsign/internal/sign"
	"testing"
)

// The helper uses the real worker protocol and dispatcher, while replacing the
// expensive runtime constructor with a deterministic Session fixture.
func TestRemoteSessionHelper(t *testing.T) {
	if os.Getenv("QSIGN_REMOTE_HELPER") == "" {
		return
	}
	in, out := os.NewFile(3, "remote-request"), os.NewFile(4, "remote-response")
	defer in.Close()
	defer out.Close()
	create := func(context.Context, Options) (*Session, error) {
		s := NewSkeleton(env.Data{UIN: 100, AndroidID: "child"})
		s.signer = func(_ context.Context, req sign.Request) (*sign.Result, error) {
			return &sign.Result{Sign: append([]byte("signed:"), req.Buffer...), Extra: []byte(req.UIN), Token: []byte(s.Env.AndroidID)}, nil
		}
		s.Runtime.Global.Set("typed", &jni.DetectionResult{Type: "qsign/internal/jni.DetectionResult", CheckVal: "aa", XorVal: "bb", MaskVal: "cc", BitVal: "dd"})
		s.Runtime.Global.Set("plain", "worker-value")
		return s, nil
	}
	if err := serveProcessWorker(in, out, create); err != nil {
		os.Exit(3)
	}
}

func remoteHelperCommand() *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestRemoteSessionHelper$")
	cmd.Env = append(os.Environ(), "QSIGN_REMOTE_HELPER=1")
	return cmd
}

func newFakeRemote(t *testing.T) *Session {
	t.Helper()
	p, err := startProcessRuntime(context.Background(), Options{}, remoteHelperCommand())
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{Env: env.Data{UIN: 100, AndroidID: "parent"}, remote: p, serial: make(chan struct{}, 1)}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestRemoteSessionSignEnvGlobalsAndClose(t *testing.T) {
	s := newFakeRemote(t)
	if s.WorkerPID() <= 0 {
		t.Fatal("worker PID missing")
	}
	result, err := s.Sign(context.Background(), sign.Request{Cmd: "test", Buffer: []byte("payload"), UIN: ""})
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Sign) != "signed:payload" || string(result.Extra) != RequestWithDefaults(s.Env, sign.Request{}).UIN {
		// RequestWithDefaults supplies the profile UIN, proving the request crossed
		// the remote route and was handled by the child signer.
		t.Fatalf("unexpected sign result: %+v", result)
	}
	updated := env.Data{UIN: 200, AndroidID: "changed", GUID: "guid"}
	if err := s.SetEnv(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	if s.Env != updated {
		t.Fatalf("parent environment not updated: %+v", s.Env)
	}
	result, err = s.Sign(context.Background(), sign.Request{Cmd: "after-env", Buffer: []byte("payload")})
	if err != nil || string(result.Token) != "changed" {
		t.Fatalf("child environment not updated: result=%+v err=%v", result, err)
	}
	globals := s.Globals()
	if globals["plain"] != "worker-value" {
		t.Fatalf("plain global: %#v", globals["plain"])
	}
	detection, ok := globals["typed"].(*jni.DetectionResult)
	if !ok || detection.CheckVal != "aa" || detection.BitVal != "dd" {
		t.Fatalf("typed global: %#v (%T)", globals["typed"], globals["typed"])
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !s.IsClosed() {
		t.Fatal("closed remote session not marked closed")
	}
	if _, err := s.Sign(context.Background(), sign.Request{Buffer: []byte("after-close")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("close error: %v", err)
	}
}

func TestRemoteSessionWorkerFailurePoisonsSession(t *testing.T) {
	s := newFakeRemote(t)
	if err := s.remote.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(context.Background(), sign.Request{Buffer: []byte("dead")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("dead worker error: %v", err)
	}
	if !s.IsClosed() {
		t.Fatal("dead worker did not poison session")
	}
}

func TestRemoteWireDetectionShape(t *testing.T) {
	value := &jni.DetectionResult{Type: "qsign/internal/jni.DetectionResult", CheckVal: "a"}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["type"] != value.Type || decoded["checkVal"] != "a" {
		t.Fatalf("wire shape: %#v", decoded)
	}
}
