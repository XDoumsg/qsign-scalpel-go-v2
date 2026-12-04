package linuxqq319

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"strings"
	"time"

	"qsign/internal/sign"
)

type Options struct {
	// Clock 允许测试固定 system_clock；服务运行时默认使用 time.Now。
	Clock func() time.Time
	// InitField3 对应已观察到的 native owner +0x40 字符串。
	InitField3 []byte
	// CallerPathMatchesWrapper 仅用于重放 native 的 dladdr/strstr 命中分支。
	CallerPathMatchesWrapper bool
}

type Signer struct {
	clock                    func() time.Time
	initField3               []byte
	callerPathMatchesWrapper bool
	tables                   vm35Tables
}

// Trace 保存每个已还原阶段的输出，用于与 native 快照交叉核对。
type Trace struct {
	Seconds                  int64
	Nanoseconds              int64
	Microseconds             int64
	Command                  string
	Sequence                 int32
	ParentMarker             byte
	CallerPathMatchesWrapper bool
	VM2Output                []byte
	VM3Result                []byte
	Selector6                []byte
	ParentSource             []byte
	Selector7                []byte
	VM35Input                []byte
	InitialChain             []byte
	NativeExtra              []byte
	EffectivePayload         []byte
	Signature                []byte
}

// NewSigner 创建仅适用于 Linux QQ 3.2.19-39038 的纯 Go signer。
func NewSigner(options Options) (*Signer, error) {
	if err := validateInitField3(options.InitField3); err != nil {
		return nil, err
	}
	tables, err := loadVM35Tables()
	if err != nil {
		return nil, err
	}
	clock := options.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Signer{
		clock:                    clock,
		initField3:               append([]byte(nil), options.InitField3...),
		callerPathMatchesWrapper: options.CallerPathMatchesWrapper,
		tables:                   tables,
	}, nil
}

// Sign 根据原生请求和当前时钟生成 sign/extra。该 profile 的 token builder
// 在已验证的无账号初始化路径中返回空值。
func (s *Signer) Sign(ctx context.Context, request sign.Request) (*sign.Result, error) {
	if s == nil {
		return nil, fmt.Errorf("Linux QQ signer is nil")
	}
	if ctx == nil {
		return nil, fmt.Errorf("sign context is nil")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	trace, err := s.DeriveAt(request, s.clock())
	if err != nil {
		return nil, err
	}
	return &sign.Result{
		Sign:  append([]byte(nil), trace.Signature...),
		Extra: append([]byte(nil), trace.NativeExtra...),
	}, nil
}

// DeriveAt 在指定时间重建签名路径，并返回各阶段数据供固定样本验证。
func (s *Signer) DeriveAt(request sign.Request, at time.Time) (Trace, error) {
	if s == nil {
		return Trace{}, fmt.Errorf("Linux QQ signer is nil")
	}
	if request.Cmd == "" || strings.IndexByte(request.Cmd, 0) >= 0 {
		return Trace{}, fmt.Errorf("command must be non-empty and contain no NUL")
	}
	if err := validateInitField3(s.initField3); err != nil {
		return Trace{}, err
	}
	nanoseconds := int64(at.Nanosecond())
	seconds := at.Unix()
	microseconds, err := clockMicroseconds(seconds, nanoseconds)
	if err != nil {
		return Trace{}, err
	}

	vm2 := deriveVM2(microseconds)
	extra, err := serializeInitField3(s.initField3)
	if err != nil {
		return Trace{}, err
	}
	effectivePayload := make([]byte, 0, len(extra)+len(request.Buffer))
	effectivePayload = append(effectivePayload, extra...)
	effectivePayload = append(effectivePayload, request.Buffer...)
	vm3 := deriveVM3(effectivePayload, microseconds, vm2)
	selector6 := make([]byte, 16)
	copy(selector6[:4], vm2)
	binary.BigEndian.PutUint32(selector6[4:8], uint32(microseconds))
	vm3Digest := md5.Sum(vm3)
	copy(selector6[8:], vm3Digest[:8])

	checksum := crc32.ChecksumIEEE(selector6)
	parentSource := make([]byte, 20)
	parentSource[0], parentSource[1] = 0x0c, 0x15
	parentSource[2], parentSource[3] = byte(checksum>>24), byte(checksum>>16)
	copy(parentSource[4:], selector6)

	candidate := byte(0x80)
	if strings.Contains(request.Cmd, "login") || strings.Contains(request.Cmd, "Login") {
		candidate |= 0x02
	}
	marker := candidate
	if !s.callerPathMatchesWrapper {
		marker |= 0x08
	}
	selector7 := make([]byte, 21)
	copy(selector7[:5], parentSource[:5])
	selector7[5] = marker
	copy(selector7[6:], parentSource[5:])
	vm35Input := append([]byte(nil), selector7[2:]...)
	vm35Input = append(vm35Input, vm35Trailer)
	if len(vm35Input) != vm35InputBytes {
		return Trace{}, fmt.Errorf("internal VM35 input length is %d", len(vm35Input))
	}

	signature := transformVM35(vm35Input, vm35KeySeed, vm35B8, s.tables)
	if len(signature) != 32 {
		return Trace{}, fmt.Errorf("internal VM35 sign length is %d", len(signature))
	}
	return Trace{
		Seconds:                  seconds,
		Nanoseconds:              nanoseconds,
		Microseconds:             microseconds,
		Command:                  request.Cmd,
		Sequence:                 request.Seq,
		ParentMarker:             marker,
		CallerPathMatchesWrapper: s.callerPathMatchesWrapper,
		VM2Output:                vm2,
		VM3Result:                vm3,
		Selector6:                selector6,
		ParentSource:             parentSource,
		Selector7:                selector7,
		VM35Input:                vm35Input,
		InitialChain:             append([]byte(nil), vm35B8...),
		NativeExtra:              extra,
		EffectivePayload:         effectivePayload,
		Signature:                signature,
	}, nil
}

func validateInitField3(value []byte) error {
	if bytes.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("init field3 cannot contain NUL")
	}
	if len(value) > 252 {
		return fmt.Errorf("init field3 exceeds native 252-byte limit")
	}
	return nil
}

func serializeInitField3(value []byte) ([]byte, error) {
	if err := validateInitField3(value); err != nil {
		return nil, err
	}
	if len(value) == 0 {
		return nil, nil
	}
	extra := []byte{0x12}
	length := len(value)
	for length > 0x7f {
		extra = append(extra, byte(length&0x7f)|0x80)
		length >>= 7
	}
	extra = append(extra, byte(length))
	extra = append(extra, value...)
	if len(extra) > 0xff {
		return nil, fmt.Errorf("serialized init field3 exceeds native output capacity")
	}
	return extra, nil
}
