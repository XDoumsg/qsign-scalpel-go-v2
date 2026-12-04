package linuxqq319

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"qsign/internal/sign"
)

//go:embed testdata/native_fixtures.json
var nativeFixturesJSON []byte

// nativeFixture 是 native wrapper 在固定输入下的逐阶段输出。
// 字段覆盖整条链路，只要纯算在任何一步偏一位，对应字段就会不匹配，
// 因此它同时充当"实现说明"和"回归基线"。
type nativeFixture struct {
	Name                string `json:"name"`
	Seconds             int64  `json:"seconds"`
	Nanoseconds         int64  `json:"nanoseconds"`
	Microseconds        int64  `json:"microseconds"`
	Command             string `json:"command"`
	Sequence            int32  `json:"sequence"`
	PayloadHex          string `json:"payload_hex"`
	InitField3Hex       string `json:"init_field3_hex"`
	CallerPathMatches   bool   `json:"caller_path_matches_wrapper"`
	VM2Hex              string `json:"vm2_hex"`
	VM3Hex              string `json:"vm3_hex"`
	Selector6Hex        string `json:"selector6_hex"`
	ParentSourceHex     string `json:"parent_source_hex"`
	Selector7Hex        string `json:"selector7_hex"`
	ParentMarker        byte   `json:"parent_marker"`
	VM35InputHex        string `json:"vm35_input_hex"`
	InitialChainHex     string `json:"initial_chain_hex"`
	NativeExtraHex      string `json:"native_extra_hex"`
	EffectivePayloadHex string `json:"effective_payload_hex"`
	NativeSignHex       string `json:"native_sign_hex"`
}

// readNativeFixtures 解析内嵌样本，并断言样本数量。
// 数量断言能发现 fixture 文件被误裁剪或合并的情况。
func readNativeFixtures(t *testing.T) []nativeFixture {
	t.Helper()
	var fixtures []nativeFixture
	if err := json.Unmarshal(nativeFixturesJSON, &fixtures); err != nil {
		t.Fatalf("decode native fixtures: %v", err)
	}
	if len(fixtures) != 48 {
		t.Fatalf("native fixture count = %d, want 48", len(fixtures))
	}
	return fixtures
}

func decodeFixtureHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode fixture hex %q: %v", value, err)
	}
	return decoded
}

func requireHexEqual(t *testing.T, name, field string, got []byte, want string) {
	t.Helper()
	if actual := hex.EncodeToString(got); actual != want {
		t.Fatalf("fixture %s %s mismatch:\n got %s\nwant %s", name, field, actual, want)
	}
}

// TestNativeFixturesMatchEveryRecoveredStage 是纯算正确性的主判据：
// 逐样本、逐阶段比对 native 输出。失败时错误信息会指出是哪个样本的哪个字段，
// 便于直接定位到对应阶段函数。
func TestNativeFixturesMatchEveryRecoveredStage(t *testing.T) {
	for _, fixture := range readNativeFixtures(t) {
		t.Run(fixture.Name, func(t *testing.T) {
			initField3 := decodeFixtureHex(t, fixture.InitField3Hex)
			payload := decodeFixtureHex(t, fixture.PayloadHex)
			signer, err := NewSigner(Options{
				InitField3:               initField3,
				CallerPathMatchesWrapper: fixture.CallerPathMatches,
			})
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			trace, err := signer.DeriveAt(sign.Request{
				Cmd: fixture.Command, Buffer: payload, Seq: fixture.Sequence,
			}, time.Unix(fixture.Seconds, fixture.Nanoseconds))
			if err != nil {
				t.Fatalf("DeriveAt: %v", err)
			}
			if trace.Microseconds != fixture.Microseconds {
				t.Fatalf("microseconds = %d, want %d", trace.Microseconds, fixture.Microseconds)
			}
			if trace.ParentMarker != fixture.ParentMarker {
				t.Fatalf("parent marker = 0x%02x, want 0x%02x", trace.ParentMarker, fixture.ParentMarker)
			}
			for _, check := range []struct {
				field string
				got   []byte
				want  string
			}{
				{"vm2", trace.VM2Output, fixture.VM2Hex},
				{"vm3", trace.VM3Result, fixture.VM3Hex},
				{"selector6", trace.Selector6, fixture.Selector6Hex},
				{"parent source", trace.ParentSource, fixture.ParentSourceHex},
				{"selector7", trace.Selector7, fixture.Selector7Hex},
				{"VM35 input", trace.VM35Input, fixture.VM35InputHex},
				{"initial chain", trace.InitialChain, fixture.InitialChainHex},
				{"native extra", trace.NativeExtra, fixture.NativeExtraHex},
				{"effective payload", trace.EffectivePayload, fixture.EffectivePayloadHex},
				{"native sign", trace.Signature, fixture.NativeSignHex},
			} {
				requireHexEqual(t, fixture.Name, check.field, check.got, check.want)
			}
		})
	}
}

// TestSignUsesConfiguredClockAndReturnsNativeFields 验证 Sign 入口：
// 注入固定时钟后必须复现 native sign，extra 与样本一致，且该 profile 不产出 token。
func TestSignUsesConfiguredClockAndReturnsNativeFields(t *testing.T) {
	fixture := readNativeFixtures(t)[0]
	at := time.Unix(fixture.Seconds, fixture.Nanoseconds)
	signer, err := NewSigner(Options{Clock: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	result, err := signer.Sign(context.Background(), sign.Request{
		Cmd:    fixture.Command,
		Buffer: decodeFixtureHex(t, fixture.PayloadHex),
		Seq:    fixture.Sequence,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	requireHexEqual(t, fixture.Name, "sign", result.Sign, fixture.NativeSignHex)
	requireHexEqual(t, fixture.Name, "extra", result.Extra, fixture.NativeExtraHex)
	if len(result.Token) != 0 {
		t.Fatalf("token length = %d, want empty for the captured profile", len(result.Token))
	}
}

// TestSignerRejectsInvalidInitField3 覆盖 init_field3 的边界：
// 含 NUL、超过 252 字节必须拒绝；正好 252 字节必须接受。
func TestSignerRejectsInvalidInitField3(t *testing.T) {
	for name, value := range map[string][]byte{
		"nul":      {'a', 0, 'b'},
		"too-long": make([]byte, 253),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSigner(Options{InitField3: value}); err == nil {
				t.Fatal("NewSigner unexpectedly accepted invalid init field3")
			}
		})
	}
	if _, err := NewSigner(Options{InitField3: bytes.Repeat([]byte{'x'}, 252)}); err != nil {
		t.Fatalf("252-byte init field3 should fit native output: %v", err)
	}
}

// TestDeriveAtRejectsInvalidCommand 验证命令字校验：
// 空串与内含 NUL 的串都会在 native 侧被截断，纯算侧必须提前拒绝。
func TestDeriveAtRejectsInvalidCommand(t *testing.T) {
	signer, err := NewSigner(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"", "wtlogin.\x00login"} {
		if _, err := signer.DeriveAt(sign.Request{Cmd: command}, time.Unix(1, 0)); err == nil {
			t.Fatalf("DeriveAt unexpectedly accepted command %q", command)
		}
	}
}

// TestSignHonorsCanceledContext 验证已取消的 ctx 不会返回签名结果。
func TestSignHonorsCanceledContext(t *testing.T) {
	signer, err := NewSigner(Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = signer.Sign(ctx, sign.Request{Cmd: "wtlogin.login"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Sign error = %v, want context.Canceled", err)
	}
}

// ExampleNewSigner 展示最小调用方式：固定命令字与 buffer，输出长度恒为 32。
func ExampleNewSigner() {
	signer, err := NewSigner(Options{})
	if err != nil {
		panic(err)
	}
	result, err := signer.Sign(context.Background(), sign.Request{
		Cmd: "wtlogin.login", Buffer: []byte{0x01, 0x02}, Seq: 10002,
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("sign=%d extra=%d token=%d\n", len(result.Sign), len(result.Extra), len(result.Token))
	// Output: sign=32 extra=0 token=0
}
