package session

import (
	"context"
	"errors"
	"fmt"
	"qsign/internal/env"
	"qsign/internal/profile"
	"qsign/internal/qq"
	"qsign/internal/sign"
	"time"
)

func (s *Session) withSerialTimeout(ctx context.Context, timeout time.Duration, fn func() error) error {
	if s == nil {
		return ErrClosed
	}
	borrowCtx := ctx
	var cancel context.CancelFunc
	if sessionBorrowTimeout > 0 {
		borrowCtx, cancel = context.WithTimeout(ctx, sessionBorrowTimeout)
	}
	if cancel != nil {
		defer cancel()
	}
	if err := s.acquire(borrowCtx); err != nil {
		return err
	}
	if s.closed.Load() {
		s.release()
		return ErrClosed
	}
	select {
	case <-ctx.Done():
		s.release()
		return ctx.Err()
	default:
	}
	if timeout <= 0 {
		defer s.release()
		return runSerialFunc(fn)
	}
	done := make(chan error, 1)
	go func() {
		defer s.release()
		done <- runSerialFunc(fn)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		s.abandonAfter(done)
		return context.DeadlineExceeded
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			s.abandonAfter(done)
		}
		return ctx.Err()
	}
}

func runSerialFunc(fn func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if recoveredErr, ok := recovered.(error); ok {
				err = recoveredErr
				return
			}
			err = fmt.Errorf("session panic: %v", recovered)
		}
	}()
	return fn()
}

func (s *Session) abandonAfter(done <-chan error) {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.remote != nil {
		_ = s.closeRuntime()
		return
	}
	go func() {
		<-done
		_ = s.closeRuntime()
	}()
}

func (s *Session) closeLocked() error {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	return s.closeRuntime()
}

func (s *Session) closeRuntime() error {
	if s == nil || !s.runtimeClosed.CompareAndSwap(false, true) {
		return nil
	}
	if s.remote != nil {
		return s.remote.Close()
	}
	if s.Runtime == nil {
		return nil
	}
	return s.Runtime.Close()
}

func (s *Session) IsClosed() bool {
	return s == nil || s.closed.Load() || (s.remote != nil && s.remote.Dead())
}

func (s *Session) acquire(ctx context.Context) error {
	if s.serial == nil {
		s.serial = make(chan struct{}, 1)
	}
	select {
	case s.serial <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Session) release() {
	<-s.serial
}

func RequestWithDefaults(envData env.Data, req sign.Request) sign.Request {
	defaults := profile.DefaultSmokeInputProfile()
	if req.Qua == "" {
		req.Qua = envData.Qua()
	}
	if req.Cmd == "" {
		req.Cmd = defaults.Cmd
	}
	if req.Buffer == nil {
		req.Buffer = defaults.Buffer()
	}
	if req.Seq == 0 {
		req.Seq = defaults.Seq
	}
	if req.UIN == "" {
		req.UIN = defaults.SignUIN
	}
	return req
}

func byteDataWithDefaults(envData env.Data, req qq.ByteDataRequest) qq.ByteDataRequest {
	defaults := profile.DefaultSmokeInputProfile()
	if req.UIN == "" {
		req.UIN = defaults.SignUIN
	}
	if req.Data == "" {
		req.Data = defaults.Cmd
	}
	if req.Salt == nil {
		req.Salt = defaults.Buffer()
	}
	if req.GUID == "" {
		req.GUID = envData.GUID
	}
	return req
}
