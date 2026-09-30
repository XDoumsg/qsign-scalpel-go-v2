package session

import (
	"context"
	"fmt"
	"qsign/internal/channel"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/qq"
	"qsign/internal/runtime"
	"qsign/internal/sign"
	"time"
)

func (s *Session) IsBusy() bool {
	if s == nil || s.serial == nil {
		return false
	}
	return len(s.serial) > 0
}

func NewSkeleton(envData env.Data) *Session {
	return &Session{
		Env:     envData,
		Runtime: runtime.NewSkeleton(envData),
		serial:  make(chan struct{}, 1),
	}
}

func New(ctx context.Context, opts Options) (*Session, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("session config is required")
	}
	if opts.Protocol.Path == "" {
		return nil, fmt.Errorf("session protocol is required")
	}
	if opts.Env.Protocol.Path == "" {
		opts.Env.Protocol = opts.Protocol
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	if useHypervisorWorker(opts.Engine) && !hypervisorWorkerChild {
		return newRemoteSession(ctx, opts)
	}
	rt, err := runtime.New(runtime.Options{
		RepoRoot:   opts.RepoRoot,
		Config:     opts.Config,
		Protocol:   opts.Protocol,
		Env:        opts.Env,
		Engine:     opts.Engine,
		Verbose:    opts.Verbose,
		Epoch:      opts.Epoch,
		RandomSeed: opts.RandomSeed,
		UID:        opts.UID,
		PID:        opts.PID,
		PPID:       opts.PPID,
		InitSlices: opts.InitSlices,
		PreSlices:  opts.PreSlices,
		PostSlices: opts.PostSlices,
		Trace:      opts.Trace,
	})
	if err != nil {
		return nil, err
	}
	s := &Session{
		Env:     opts.Env,
		Runtime: rt,
		serial:  make(chan struct{}, 1),
	}
	if err := s.withSerialTimeout(ctx, sessionWarmupTimeout, rt.InitFEKit); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Session) Sign(ctx context.Context, req sign.Request) (*sign.Result, error) {
	started := time.Now()
	var result *sign.Result
	err := s.withSerial(ctx, func() error {
		if s.signer != nil {
			var err error
			result, err = s.signer(ctx, RequestWithDefaults(s.Env, req))
			return err
		}
		if s.remote != nil {
			return s.remoteCall(ctx, "Sign", RequestWithDefaults(s.Env, req), &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.Sign(RequestWithDefaults(s.Env, req))
		return err
	})
	if err != nil {
		s.recordExecution(req.Cmd, started, err)
		return nil, err
	}
	s.recordExecution(req.Cmd, started, nil)
	return result, nil
}

func (s *Session) ExchangeClient(opts exchange.ClientOptions) *exchange.Client {
	if opts.AndroidID == "" && s != nil {
		opts.AndroidID = s.Env.AndroidID
	}
	if opts.AppID == 0 && s != nil {
		opts.AppID = int32(s.Env.AppID())
	}
	if opts.Reserve == nil {
		opts.Reserve = s.ReserveBuilder("")
	}
	return exchange.NewClient(opts)
}

func (s *Session) ReserveBuilder(uin string) exchange.ReserveBuilder {
	return func(ctx context.Context, command string, payload []byte, sequence int32) ([]byte, error) {
		if s == nil {
			return nil, ErrClosed
		}
		signFunc := s.Sign
		if s.signer != nil {
			signFunc = s.signer
		}
		if uin == "" {
			uin = fmt.Sprintf("%d", s.Env.UIN)
		}
		result, err := signFunc(ctx, sign.Request{
			Cmd:    command,
			Buffer: payload,
			Seq:    sequence,
			UIN:    uin,
		})
		if err != nil {
			return nil, err
		}
		return exchange.BuildSSOReserve(*result), nil
	}
}

func (s *Session) SetEnv(ctx context.Context, envData env.Data) error {
	return s.withSerial(ctx, func() error {
		if sameEnv(s.Env, envData) {
			return nil
		}
		if s.remote != nil {
			if err := s.remoteCall(ctx, "SetEnv", envData, nil); err != nil {
				return err
			}
			s.Env = envData
			return nil
		}
		if s.Runtime != nil {
			if err := s.Runtime.ChangeUin(envData); err != nil {
				return err
			}
		}
		s.Env = envData
		return nil
	})
}

func sameEnv(a, b env.Data) bool {
	return a.UIN == b.UIN &&
		a.AndroidID == b.AndroidID &&
		a.GUID == b.GUID &&
		a.Qimei36 == b.Qimei36 &&
		a.ClientIP == b.ClientIP &&
		a.Protocol.Version == b.Protocol.Version &&
		a.Protocol.AppID == b.Protocol.AppID
}

func (s *Session) Energy(ctx context.Context, req qq.EnergyRequest) ([]byte, error) {
	started := time.Now()
	var result []byte
	err := s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "Energy", req, &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.Energy(req)
		return err
	})
	if err != nil {
		s.recordExecution(firstNonEmpty(req.Data, "energy"), started, err)
		return nil, err
	}
	s.recordExecution(firstNonEmpty(req.Data, "energy"), started, nil)
	return result, nil
}

func (s *Session) RequestToken(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "RequestToken", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.RequestToken()
	})
}

func (s *Session) InitSafeMode(ctx context.Context, safe bool) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "InitSafeMode", safe, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.InitSafeMode(safe)
	})
}

func (s *Session) DispatchEvent(ctx context.Context, cmd string, uin string) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "DispatchEvent", struct{ Cmd, UIN string }{cmd, uin}, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.DispatchEvent(cmd, uin)
	})
}

func (s *Session) SetChannelProxy(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "SetChannelProxy", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.SetChannelProxy(0)
	})
}

func (s *Session) SetCmdWhiteListChangeCallback(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "SetCmdWhiteListChangeCallback", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.SetCmdWhiteListChangeCallback(0)
	})
}

func (s *Session) InitDtnLog(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "InitDtnLog", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.InitDtnLog(0, 0)
	})
}

func (s *Session) InitDtnContext(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "InitDtnContext", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.InitDtnContext(0)
	})
}

func (s *Session) InitDtnUin(ctx context.Context, uin string) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "InitDtnUin", uin, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.InitDtnUin(uin)
	})
}

func (s *Session) QSecDoSomething(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "QSecDoSomething", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.QSecDoSomething(0)
	})
}

func (s *Session) InitReport(ctx context.Context) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "InitReport", nil, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.InitReport()
	})
}

func (s *Session) OnNativeReceive(ctx context.Context, cmd string, data []byte, callbackID int64) error {
	return s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "OnNativeReceive", struct {
				Cmd        string
				Data       []byte
				CallbackID int64
			}{cmd, data, callbackID}, nil)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		return s.Runtime.OnNativeReceive(cmd, data, callbackID)
	})
}

func (s *Session) CmdWhiteList(ctx context.Context) ([]string, error) {
	started := time.Now()
	var result []string
	err := s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "CmdWhiteList", nil, &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.CmdWhiteList()
		return err
	})
	if err != nil {
		s.recordExecution("get_cmd_whitelist", started, err)
		return nil, err
	}
	s.recordExecution("get_cmd_whitelist", started, nil)
	return result, nil
}

func (s *Session) GetEst(ctx context.Context) ([]byte, error) {
	started := time.Now()
	var result []byte
	err := s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "GetEst", nil, &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.GetEst()
		return err
	})
	if err != nil {
		s.recordExecution("get_est", started, err)
		return nil, err
	}
	s.recordExecution("get_est", started, nil)
	return result, nil
}

func (s *Session) EstInfo(ctx context.Context) (string, error) {
	var result string
	err := s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "EstInfo", nil, &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.EstInfo()
		return err
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

func (s *Session) GetXwDebugID(ctx context.Context, uin string) ([]byte, error) {
	started := time.Now()
	var result []byte
	err := s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "GetXwDebugID", uin, &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.GetXwDebugID(uin)
		return err
	})
	if err != nil {
		s.recordExecution("xwdebug", started, err)
		return nil, err
	}
	s.recordExecution("xwdebug", started, nil)
	return result, nil
}

func (s *Session) ByteData(ctx context.Context, req qq.ByteDataRequest) ([]byte, error) {
	started := time.Now()
	var result []byte
	err := s.withSerial(ctx, func() error {
		if s.remote != nil {
			return s.remoteCall(ctx, "ByteData", byteDataWithDefaults(s.Env, req), &result)
		}
		if s.Runtime == nil {
			return fmt.Errorf("session runtime is nil")
		}
		var err error
		result, err = s.Runtime.ByteData(byteDataWithDefaults(s.Env, req))
		return err
	})
	if err != nil {
		s.recordExecution(firstNonEmpty(req.Data, "bytedata"), started, err)
		return nil, err
	}
	s.recordExecution(firstNonEmpty(req.Data, "bytedata"), started, nil)
	return result, nil
}

func (s *Session) Packets() []channel.SsoPacket {
	if s != nil && s.remote != nil {
		var out []channel.SsoPacket
		_ = s.remoteState("Packets", nil, &out)
		return out
	}
	if s == nil || s.Runtime == nil || s.Runtime.Global == nil {
		return nil
	}
	packets := s.Runtime.Global.Packets()
	out := make([]channel.SsoPacket, len(packets))
	copy(out, packets)
	return out
}

func (s *Session) ClearPackets() {
	if s != nil && s.remote != nil {
		_ = s.remoteState("ClearPackets", nil, nil)
		return
	}
	if s == nil || s.Runtime == nil || s.Runtime.Global == nil {
		return
	}
	s.Runtime.Global.ClearPackets()
}

func (s *Session) SetPackets(packets []channel.SsoPacket) {
	if s != nil && s.remote != nil {
		_ = s.remoteState("SetPackets", packets, nil)
		return
	}
	if s == nil || s.Runtime == nil || s.Runtime.Global == nil {
		return
	}
	s.Runtime.Global.SetPackets(packets)
}

func (s *Session) Globals() map[string]any {
	if s != nil && s.remote != nil {
		return s.remoteGlobals()
	}
	if s == nil || s.Runtime == nil || s.Runtime.Global == nil {
		return nil
	}
	return s.Runtime.Global.Snapshot()
}

func (s *Session) GlobalValue(key string) (any, bool) {
	if s != nil && s.remote != nil {
		v, ok := s.remoteGlobals()[key]
		return v, ok
	}
	if s == nil || s.Runtime == nil || s.Runtime.Global == nil {
		return nil, false
	}
	return s.Runtime.Global.Get(key)
}

func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	if err := s.acquire(context.Background()); err != nil {
		return err
	}
	defer s.release()
	return s.closeLocked()
}

func (s *Session) CloseIfIdle() (bool, error) {
	if s == nil {
		return false, nil
	}
	if s.serial == nil {
		s.serial = make(chan struct{}, 1)
	}
	select {
	case s.serial <- struct{}{}:
	default:
		return false, nil
	}
	defer s.release()
	if s.closed.Load() {
		return true, nil
	}
	return true, s.closeLocked()
}

func (s *Session) withSerial(ctx context.Context, fn func() error) error {
	return s.withSerialTimeout(ctx, sessionTaskTimeout, fn)
}
