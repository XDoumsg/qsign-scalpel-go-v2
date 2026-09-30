package session

import (
	"context"
	"io"
	"qsign/internal/env"
	"qsign/internal/sign"
	"testing"
	"time"
)

func TestWorkerOwnsIdleLease(t *testing.T) {
	in, send := io.Pipe()
	receive, out := io.Pipe()
	defer send.Close()
	defer receive.Close()
	s := NewSkeleton(env.Data{})
	entered, release := make(chan struct{}), make(chan struct{})
	s.signer = func(context.Context, sign.Request) (*sign.Result, error) {
		close(entered)
		<-release
		return &sign.Result{}, nil
	}
	done := make(chan error, 1)
	go func() {
		done <- serveManagedWorker(in, out, func(context.Context, Options) (*Session, error) { return s, nil }, func(Options) time.Duration { return 30 * time.Millisecond })
	}()
	scanner := processScanner(receive)
	exchange := func(req processRequest) {
		t.Helper()
		if err := writeProcessFrame(send, req); err != nil {
			t.Fatal(err)
		}
		var response processResponse
		if err := readProcessFrame(scanner, &response); err != nil {
			t.Fatal(err)
		}
		if response.Error != "" {
			t.Fatal(response.Error)
		}
	}
	exchange(processRequest{Method: "init", Args: []byte(`{}`)})
	if err := writeProcessFrame(send, processRequest{Method: "Sign", Args: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	<-entered
	select {
	case err := <-done:
		t.Fatalf("expired active request: %v", err)
	case <-time.After(70 * time.Millisecond):
	}
	if s.IsClosed() {
		t.Fatal("closed busy session")
	}
	close(release)
	var response processResponse
	if err := readProcessFrame(scanner, &response); err != nil {
		t.Fatal(err)
	}
	// A follow-up operation renews the worker-owned lease.
	exchange(processRequest{Method: "Packets", Args: []byte(`null`)})
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("worker did not expire idle session")
	}
	if !s.IsClosed() || !s.runtimeClosed.Load() {
		t.Fatal("worker did not destroy its session")
	}
}
