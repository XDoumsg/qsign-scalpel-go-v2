// Package linuxqq319 是 Linux QQ 3.2.19-39038 wrapper getSign 的纯算实现。
//
// 这里的"纯算"指用普通 Go 代码重放 native 的签名算法，不属于模拟器方案：
// 运行时不加载 ELF／不创建 CPU 或内存上下文，也不依赖 unicorn、dynarmic、
// gonidbg 或 unidbg。文件名里的 VM2／VM3／VM35 是 native 侧被虚拟化保护的
// 三段算法编号，本包只是把这三段算法逐条翻译出来，没有实现任何字节码解释器。
//
// 正确性由 testdata/native_fixtures.json 中 48 组 native 采集样本逐阶段
// 交叉比对保证：任何一个常量、字节序或位宽写错都会在该样本上直接失败。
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

// Options 是构造 Signer 的输入。所有字段都是不可变的配置，
// 构造完成后不再修改，因此 Signer 可以被多个 goroutine 并发使用。
type Options struct {
	// Clock 允许测试固定 system_clock；服务运行时默认使用 time.Now。
	// 签名结果与秒内微秒强相关，端到端比对必须能注入固定时钟。
	Clock func() time.Time
	// InitField3 对应已观察到的 native owner +0x40 字符串。
	// 它会被序列化成 /sign 返回的 extra，并参与 VM3 的摘要输入。
	InitField3 []byte
	// CallerPathMatchesWrapper 仅用于重放 native 的 dladdr/strstr 命中分支。
	// native 会用调用者模块路径判断自己是否被 wrapper 直接调用，命中与否
	// 决定 marker 的 0x08 位，进而改变最终 sign；纯算侧没有调用栈，
	// 只能由调用方显式告知这个分支结果。
	CallerPathMatchesWrapper bool
}

// Signer 是无可变状态的纯算签名器，构造后即可并发调用 Sign。
type Signer struct {
	clock                    func() time.Time
	initField3               []byte
	callerPathMatchesWrapper bool
	// tables 在 NewSigner 里解析一次，避免每次签名重复解十六进制常量。
	tables vm35Tables
}

// Trace 保存每个已还原阶段的输出，用于与 native 快照交叉核对。
// 字段顺序即 native 的推导顺序：VM2 → extra → VM3 → selector6 →
// parentSource → selector7 → VM35 输入 → 最终 32 字节 sign。
type Trace struct {
	Seconds                  int64  // system_clock 的秒部分
	Nanoseconds              int64  // system_clock 的纳秒部分，取值 [0, 1e9)
	Microseconds             int64  // 秒内余数换算出的微秒，可能为负（epoch 之前）
	Command                  string // 参与 marker 判定的命令字
	Sequence                 int32  // 请求序号，仅回显，不参与运算
	ParentMarker             byte   // selector7 中插入的 marker 字节
	CallerPathMatchesWrapper bool   // 复现的 dladdr 分支结果
	VM2Output                []byte // VM2 的 4 字节输出
	VM3Result                []byte // VM3 的 20 字节输出
	Selector6                []byte // vm2 || microseconds(BE) || MD5(vm3)[:8]
	ParentSource             []byte // 0x0c 0x15 || CRC32 高两字节 || selector6
	Selector7                []byte // parentSource 在偏移 5 处插入 marker
	VM35Input                []byte // selector7[2:] || 0x04，固定 20 字节
	InitialChain             []byte // VM35 第一块的链值，即 B8 常量
	NativeExtra              []byte // init_field3 的序列化结果，作为 /sign 的 extra
	EffectivePayload         []byte // extra || buffer，VM3 的真实输入
	Signature                []byte // 最终 32 字节 sign
}

// NewSigner 创建仅适用于 Linux QQ 3.2.19-39038 的纯 Go signer。
// 版本绑定是刻意为之：常量表来自唯一确认过的 wrapper 版本，
// 换版本必须重新采样样本并重做整条链路，不能复用本 signer。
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
		clock: clock,
		// 拷贝入参：调用方后续复用同一个切片不会影响已构造的 signer。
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
	// 纯算不阻塞、无 I/O，这里仍先看一次 ctx：调用方取消后不应再返回成功结果。
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	trace, err := s.DeriveAt(request, s.clock())
	if err != nil {
		return nil, err
	}
	// 返回副本，避免调用方修改结果切片时污染 Trace 里的中间态。
	return &sign.Result{
		Sign:  append([]byte(nil), trace.Signature...),
		Extra: append([]byte(nil), trace.NativeExtra...),
	}, nil
}

// DeriveAt 在指定时间重建签名路径，并返回各阶段数据供固定样本验证。
// 之所以把时间作为参数而不是直接读 clock，是为了让测试可以用
// native 采样时的秒／纳秒精确重放同一份输入。
func (s *Signer) DeriveAt(request sign.Request, at time.Time) (Trace, error) {
	if s == nil {
		return Trace{}, fmt.Errorf("Linux QQ signer is nil")
	}
	// native 用 C 字符串接收命令字，空串或内含 NUL 会在真实链路里被截断，
	// 这里提前拒绝，避免纯算结果与 native 行为悄悄分叉。
	if request.Cmd == "" || strings.IndexByte(request.Cmd, 0) >= 0 {
		return Trace{}, fmt.Errorf("command must be non-empty and contain no NUL")
	}
	if err := validateInitField3(s.initField3); err != nil {
		return Trace{}, err
	}
	nanoseconds := int64(at.Nanosecond())
	seconds := at.Unix()
	// 第 1 阶段：native 把 system_clock（int64 纳秒）换算成微秒并取秒内余数。
	microseconds, err := clockMicroseconds(seconds, nanoseconds)
	if err != nil {
		return Trace{}, err
	}

	// 第 2 阶段：VM2 以秒内微秒为种子，输出 4 字节选择子。
	vm2 := deriveVM2(microseconds)
	// 第 3 阶段：init_field3 序列化成 TLV 形式的 extra，构成 VM3 输入前缀。
	extra, err := serializeInitField3(s.initField3)
	if err != nil {
		return Trace{}, err
	}
	effectivePayload := make([]byte, 0, len(extra)+len(request.Buffer))
	effectivePayload = append(effectivePayload, extra...)
	effectivePayload = append(effectivePayload, request.Buffer...)
	// 第 4 阶段：VM3 对 extra||buffer 做 ChaCha20 流异或，得到 20 字节结果。
	vm3 := deriveVM3(effectivePayload, microseconds, vm2)
	// 第 5 阶段：拼 selector6 = vm2 || microseconds(BE) || MD5(vm3) 前 8 字节。
	// 注意 vm3 还要再哈希一次，selector6 里放的不是 vm3 本身。
	selector6 := make([]byte, 16)
	copy(selector6[:4], vm2)
	binary.BigEndian.PutUint32(selector6[4:8], uint32(microseconds))
	vm3Digest := md5.Sum(vm3)
	copy(selector6[8:], vm3Digest[:8])

	// 第 6 阶段：parentSource 用 CRC32 高两字节做长度/校验头，后面跟 selector6。
	// 只取高 16 位是 native 的既有行为，不是截断错误。
	checksum := crc32.ChecksumIEEE(selector6)
	parentSource := make([]byte, 20)
	parentSource[0], parentSource[1] = 0x0c, 0x15
	parentSource[2], parentSource[3] = byte(checksum>>24), byte(checksum>>16)
	copy(parentSource[4:], selector6)

	// 第 7 阶段：marker 的基础位是 0x80；登录类命令额外置 0x02；
	// 非 wrapper 直接调用时置 0x08。0x08 位在 48 组样本里有正反两向覆盖。
	candidate := byte(0x80)
	if strings.Contains(request.Cmd, "login") || strings.Contains(request.Cmd, "Login") {
		candidate |= 0x02
	}
	marker := candidate
	if !s.callerPathMatchesWrapper {
		marker |= 0x08
	}
	// selector7 是在 parentSource 偏移 5 的位置插入 marker 得到的 21 字节串。
	selector7 := make([]byte, 21)
	copy(selector7[:5], parentSource[:5])
	selector7[5] = marker
	copy(selector7[6:], parentSource[5:])
	// VM35 只看 selector7 的第 3 字节起（丢掉 0x0c 0x15 两个字节），
	// 再补一个 0x04 尾部标记，长度固定 20。
	vm35Input := append([]byte(nil), selector7[2:]...)
	vm35Input = append(vm35Input, vm35Trailer)
	// 长度是算法前提，写死校验防止上游改动悄悄改变分块边界。
	if len(vm35Input) != vm35InputBytes {
		return Trace{}, fmt.Errorf("internal VM35 input length is %d", len(vm35Input))
	}

	// 第 8 阶段：VM35 分两块做链式分组变换，输出即 32 字节 sign。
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
		// 链值从常量拷贝一份，避免调用方改写常量切片。
		InitialChain:     append([]byte(nil), vm35B8...),
		NativeExtra:      extra,
		EffectivePayload: effectivePayload,
		Signature:        signature,
	}, nil
}

// validateInitField3 复现 native 对 init_field3 的两条硬约束。
// 252 = 输出缓冲区 255 字节 − 1 字节 tag − 最多 2 字节长度前缀，
// 超过就必然写溢出，因此直接拒绝而不是截断。
func validateInitField3(value []byte) error {
	if bytes.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("init field3 cannot contain NUL")
	}
	if len(value) > 252 {
		return fmt.Errorf("init field3 exceeds native 252-byte limit")
	}
	return nil
}

// serializeInitField3 复现 native 的 extra 构造：1 字节 tag 0x12，
// 然后是 varint 长度（小端 7 位分组，最高位为续位），最后是原始字节。
// 输入为空时返回 nil，而不是返回只有 tag 的空段。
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
	// 与 native 输出缓冲区等长校验：超限说明长度编码与 native 不一致。
	if len(extra) > 0xff {
		return nil, fmt.Errorf("serialized init field3 exceeds native output capacity")
	}
	return extra, nil
}
