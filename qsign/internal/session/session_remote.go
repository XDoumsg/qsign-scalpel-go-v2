package session

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"qsign/internal/jni"
)

func useHypervisorWorker(engine string) bool {
	if strings.TrimSpace(engine) == "" {
		engine = os.Getenv("GONIDBG_ENGINE")
	}
	return strings.EqualFold(strings.TrimSpace(engine), "hypervisor")
}

func newRemoteSession(ctx context.Context, opts Options) (*Session, error) {
	// Trace sinks contain host pointers and cannot be transferred over IPC.
	if opts.Trace != nil {
		return nil, fmt.Errorf("Hypervisor worker does not support an in-process trace sink")
	}
	ctx, cancel := context.WithTimeout(ctx, sessionWarmupTimeout)
	defer cancel()
	remote, err := newProcessRuntime(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Session{Env: opts.Env, remote: remote, serial: make(chan struct{}, 1)}, nil
}

func (s *Session) WorkerPID() int {
	if s == nil || s.remote == nil {
		return 0
	}
	return s.remote.PID()
}

func (s *Session) remoteCall(ctx context.Context, method string, args, result any) error {
	ctx, cancel := context.WithTimeout(ctx, sessionTaskTimeout)
	defer cancel()
	err := s.remote.Call(ctx, method, args, result)
	if s.remote.Dead() {
		s.closed.Store(true)
	}
	return err
}

// State accessors have legacy signatures without context/error. Bound their
// IPC and poison on failure so later requests cannot use a partial snapshot.
func (s *Session) remoteState(method string, args, result any) error {
	ctx, cancel := context.WithTimeout(context.Background(), min(sessionTaskTimeout, 10*time.Second))
	defer cancel()
	err := s.withSerial(ctx, func() error { return s.remoteCall(ctx, method, args, result) })
	if err != nil {
		s.closed.Store(true)
		_ = s.remote.Close()
	}
	return err
}

func (s *Session) remoteGlobals() map[string]any {
	var out map[string]any
	if s.remoteState("Globals", nil, &out) != nil {
		return nil
	}
	for key, value := range out {
		if object, ok := value.(map[string]any); ok && object["type"] == "qsign/internal/jni.DetectionResult" {
			data, err := json.Marshal(object)
			if err != nil {
				continue
			}
			var detection jni.DetectionResult
			if json.Unmarshal(data, &detection) == nil {
				out[key] = &detection
			}
		}
	}
	return out
}
