package signbackend

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"qsign/internal/api"
	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/linuxqq319"
	"qsign/internal/qq"
	"qsign/internal/session"
	"qsign/internal/sign"
)

var errLinuxQQSignOnly = errors.New("Linux QQ profile supports only /sign")

type linuxQQSession struct {
	signer *linuxqq319.Signer
}

func (s *linuxQQSession) Sign(ctx context.Context, request sign.Request) (*sign.Result, error) {
	return s.signer.Sign(ctx, request)
}

func (*linuxQQSession) Energy(context.Context, qq.EnergyRequest) ([]byte, error) {
	return nil, errLinuxQQSignOnly
}

func (*linuxQQSession) GetEst(context.Context) ([]byte, error) {
	return nil, errLinuxQQSignOnly
}

func (*linuxQQSession) GetXwDebugID(context.Context, string) ([]byte, error) {
	return nil, errLinuxQQSignOnly
}

func (*linuxQQSession) ByteData(context.Context, qq.ByteDataRequest) ([]byte, error) {
	return nil, errLinuxQQSignOnly
}

func (*linuxQQSession) CmdWhiteList(context.Context) ([]string, error) {
	return nil, errLinuxQQSignOnly
}

// BuildLinuxQQSigners 只接受与已分析 wrapper 版本绑定的 backend 配置。
func BuildLinuxQQSigners(protocols []config.Protocol) (map[string]*linuxqq319.Signer, error) {
	signers := make(map[string]*linuxqq319.Signer)
	for _, protocol := range protocols {
		backend := strings.TrimSpace(protocol.Backend)
		if backend == "" {
			continue
		}
		if backend != config.BackendLinuxQQ319 {
			return nil, fmt.Errorf("protocol %q has unsupported backend %q", protocol.Version, backend)
		}
		if protocol.Version != linuxqq319.Version {
			return nil, fmt.Errorf("backend %q is pinned to version %q, got %q", backend, linuxqq319.Version, protocol.Version)
		}
		if _, exists := signers[protocol.Version]; exists {
			return nil, fmt.Errorf("duplicate Linux QQ signer profile %q", protocol.Version)
		}
		initField3, err := hex.DecodeString(strings.TrimSpace(protocol.InitField3Hex))
		if err != nil {
			return nil, fmt.Errorf("decode protocol %q init_field3_hex: %w", protocol.Version, err)
		}
		signer, err := linuxqq319.NewSigner(linuxqq319.Options{InitField3: initField3})
		if err != nil {
			return nil, fmt.Errorf("create protocol %q signer: %w", protocol.Version, err)
		}
		signers[protocol.Version] = signer
	}
	return signers, nil
}

// ConfiguredSessionFetcher 将纯 Go 桌面 signer 与 Android manager 分流。
func ConfiguredSessionFetcher(
	manager *session.Manager,
	linuxSigners map[string]*linuxqq319.Signer,
) api.FetchFunc {
	return func(ctx context.Context, envData env.Data, version string) (api.Session, error) {
		if signer, ok := linuxSigners[version]; ok {
			return &linuxQQSession{signer: signer}, nil
		}
		if manager == nil {
			return nil, fmt.Errorf("session manager is not configured for version %q", version)
		}
		return manager.Fetch(ctx, envData, version)
	}
}
