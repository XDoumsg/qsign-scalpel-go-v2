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
