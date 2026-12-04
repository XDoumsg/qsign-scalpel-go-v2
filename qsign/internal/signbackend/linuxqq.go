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

// errLinuxQQSignOnly 表示当前会话只实现了 /sign，其余接口属于 Android 会话能力。
// 用哨兵错误而不是字符串，方便上层用 errors.Is 区分"能力缺失"和"签名失败"。
var errLinuxQQSignOnly = errors.New("Linux QQ profile supports only /sign")

// linuxQQSession 把纯算 signer 适配成 api.Session。
// 它不持有会话状态、不做初始化，所以每次请求都直接落到 signer；
// 其余方法统一返回 errLinuxQQSignOnly，避免被误当成 Android 会话调用。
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
// 三条校验缺一不可：backend 名字、版本号、init_field3 编码。
// 前两条防止把纯算常量套到别的版本上（会静默签出错误 sign），
// 第三条在配置层面就把非法输入挡掉，而不是等第一次请求才报错。
func BuildLinuxQQSigners(protocols []config.Protocol) (map[string]*linuxqq319.Signer, error) {
	signers := make(map[string]*linuxqq319.Signer)
	for _, protocol := range protocols {
		backend := strings.TrimSpace(protocol.Backend)
		if backend == "" {
			// 空 backend 表示沿用 Android FEKit 会话，不属于纯算范畴。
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
// 命中纯算 profile 的版本直接返回内存里的 signer，不建会话、不占 worker；
// 未命中的版本回落到 manager，保持原有 Android 行为不变。
// manager 允许为 nil，此时未命中的版本返回错误而不是 panic。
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
