package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"qsign/internal/config"
	"qsign/internal/env"
	"qsign/internal/exchange"
	"qsign/internal/qq"
	"qsign/internal/sign"
)

func TestRequestWithDefaults(t *testing.T) {
	envData := env.Data{Protocol: config.Protocol{Qua: "test-qua"}}
	req := RequestWithDefaults(envData, sign.Request{})
	if req.Qua != "test-qua" {
		t.Fatalf("Qua = %q", req.Qua)
	}
	if req.Cmd != "wtlogin.login" {
		t.Fatalf("Cmd = %q", req.Cmd)
	}
	if len(req.Buffer) != 6 || req.Buffer[0] != 0x0A || req.Buffer[5] != 0x0F {
		t.Fatalf("Buffer = %x", req.Buffer)
	}
	if req.Seq != 10001 {
		t.Fatalf("Seq = %d", req.Seq)
	}
	if req.UIN != "1911085102" {
		t.Fatalf("UIN = %q", req.UIN)
	}
}

func TestByteDataWithDefaults(t *testing.T) {
	envData := env.Data{GUID: "guid-a"}
	req := byteDataWithDefaults(envData, qq.ByteDataRequest{})
	if req.UIN != "1911085102" {
		t.Fatalf("UIN = %q", req.UIN)
	}
	if req.Data != "wtlogin.login" {
		t.Fatalf("Data = %q", req.Data)
	}
	if !bytes.Equal(req.Salt, []byte{0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F}) {
		t.Fatalf("Salt = %x", req.Salt)
	}
	if req.GUID != "guid-a" {
		t.Fatalf("GUID = %q", req.GUID)
	}
}

func TestSessionSignHonorsCanceledContext(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := sess.Sign(ctx, sign.Request{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestSessionInitSafeModeSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.InitSafeMode(context.Background(), true); err != nil {
		t.Fatalf("InitSafeMode(true) = %v", err)
	}
	if err := sess.InitSafeMode(context.Background(), false); err != nil {
		t.Fatalf("InitSafeMode(false) = %v", err)
	}
}

func TestSessionDispatchEventSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.DispatchEvent(context.Background(), "Kicked", "10086"); err != nil {
		t.Fatalf("DispatchEvent = %v", err)
	}
}

func TestSessionChannelProxySkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.SetChannelProxy(context.Background()); err != nil {
		t.Fatalf("SetChannelProxy = %v", err)
	}
	if err := sess.SetCmdWhiteListChangeCallback(context.Background()); err != nil {
		t.Fatalf("SetCmdWhiteListChangeCallback = %v", err)
	}
}

func TestSessionDtnInitSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.InitDtnLog(context.Background()); err != nil {
		t.Fatalf("InitDtnLog = %v", err)
	}
	if err := sess.InitDtnContext(context.Background()); err != nil {
		t.Fatalf("InitDtnContext = %v", err)
	}
	if err := sess.InitDtnUin(context.Background(), "10086"); err != nil {
		t.Fatalf("InitDtnUin = %v", err)
	}
}

func TestSessionInitFacadeSkeletonNoop(t *testing.T) {
	sess := NewSkeleton(env.Data{Protocol: config.Protocol{Qua: "test-qua"}})
	if err := sess.QSecDoSomething(context.Background()); err != nil {
		t.Fatalf("QSecDoSomething = %v", err)
	}
	if err := sess.InitReport(context.Background()); err != nil {
		t.Fatalf("InitReport = %v", err)
	}
}

func TestSessionGlobalsMirrorKotlinSessionSetup(t *testing.T) {
	sess := NewSkeleton(env.Data{
		UIN:     10086,
		GUID:    "ABCDEF1234",
		Qimei36: "QIMEI-UPPER",
	})
	globals := sess.Globals()
	if globals["guid"] != "abcdef1234" || globals["qimei36"] != "qimei-upper" {
		t.Fatalf("globals = %+v", globals)
	}
	if err := sess.SetEnv(context.Background(), env.Data{
		UIN:     10087,
		GUID:    "FACEFEED",
		Qimei36: "Q36-MIXED",
	}); err != nil {
		t.Fatal(err)
	}
	globals = sess.Globals()
	if globals["guid"] != "facefeed" || globals["qimei36"] != "q36-mixed" || globals["uin"] != "10087" {
		t.Fatalf("updated globals = %+v", globals)
	}
}

func TestSessionExchangeClientUsesEnvAndReserveBuilder(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sess := NewSkeleton(env.Data{
		UIN:       10086,
		AndroidID: "android-a",
	})
	sess.signer = func(_ context.Context, req sign.Request) (*sign.Result, error) {
		if req.Cmd != "wtlogin.login" || req.Seq != 0x10000 || req.UIN != "10086" || !bytes.Equal(req.Buffer, []byte{0x0a, 0x0b}) {
			t.Fatalf("sign request = %+v buffer=%x", req, req.Buffer)
		}
		return &sign.Result{
			Sign:  []byte{0x01, 0x02},
			Token: []byte{0x03},
			Extra: []byte{0x04},
		}, nil
	}

	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		frame, err := readTestFrame(conn)
		if err != nil {
			serverDone <- err
			return
		}
		service, err := parseTestOutgoingServiceFrame(frame)
		if err != nil {
			serverDone <- err
			return
		}
		header, payload, err := exchange.ParseSSORequest(service)
		if err != nil {
			serverDone <- err
			return
		}
		if header.AppID != exchange.DefaultAppID || header.AndroidID != "android-a" || header.Command != "wtlogin.login" {
			serverDone <- unexpectedTestError{"header", header}
			return
		}
		if !bytes.Equal(payload, []byte{0x0a, 0x0b}) {
			serverDone <- unexpectedTestError{"payload", payload}
			return
		}
		fields := decodeFields(t, header.Reserve)
		assertVarint(t, fields, 11, 2052)
		nested := fields[24]
		if len(nested) != 3 {
			serverDone <- unexpectedTestError{"reserve tag 24 count", len(nested)}
			return
		}
		assertBytes(t, decodeFields(t, nested[0].bytes), 1, []byte{0x01, 0x02})
		assertBytes(t, decodeFields(t, nested[1].bytes), 2, []byte{0x03})
		assertBytes(t, decodeFields(t, nested[2].bytes), 3, []byte{0x04})

		responseService := buildTestSSOResponseService(t, header.Sequence, 0, header.Command, []byte{0xca, 0xfe})
		responseFrame, err := exchange.BuildIncomingEncryptedServiceFrame(responseService)
		if err != nil {
			serverDone <- err
			return
		}
		_, err = conn.Write(responseFrame)
		serverDone <- err
	}()

	client := sess.ExchangeClient(exchange.ClientOptions{
		Addr:       listener.Addr().String(),
		Sequence:   0x10000,
		WriteLimit: time.Second,
	})
	defer client.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := client.Send(ctx, "wtlogin.login", []byte{0x0a, 0x0b})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Sequence != 0x10000 || !bytes.Equal(resp.Response, []byte{0xca, 0xfe}) {
		t.Fatalf("response = %+v payload=%x", resp, resp.Response)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestNewManagerRequiresConfig(t *testing.T) {
	_, err := NewManager(ManagerOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestManagerFetchRequiresRegistrationWhenAutoRegisterDisabled(t *testing.T) {
	manager := newTestManager(t, false, false)
	_, err := manager.Fetch(context.Background(), env.Data{UIN: 10086}, "9.1.16")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("err = %v, want ErrSessionNotFound", err)
	}
}

func TestManagerFetchAutoRegisterRequiresDeviceKeys(t *testing.T) {
	manager := newTestManager(t, true, false)
	_, err := manager.Fetch(context.Background(), env.Data{UIN: 10086}, "9.1.16")
	if !errors.Is(err, ErrMissingKey) {
		t.Fatalf("err = %v, want ErrMissingKey", err)
	}
}

func TestManagerFetchInvalidVersion(t *testing.T) {
	manager := newTestManager(t, true, false)
	_, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "missing")
	if !errors.Is(err, ErrInvalidVersion) {
		t.Fatalf("err = %v, want ErrInvalidVersion", err)
	}
}

func TestManagerRegisterTracksUIN(t *testing.T) {
	manager := newTestManager(t, false, false)
	sess, err := manager.Register(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if sess == nil {
		t.Fatal("expected session")
	}
	if !manager.Contains(10086) {
		t.Fatal("expected registered uin")
	}
	if err := manager.CloseUIN(10086); err != nil {
		t.Fatal(err)
	}
	if manager.Contains(10086) {
		t.Fatal("expected uin removed")
	}
}

func TestManagerShareTokenReusesVersionSessionAndUpdatesEnv(t *testing.T) {
	manager := newTestManager(t, true, true)
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10087,
		AndroidID: "android-b",
		GUID:      "guid-b",
		Qimei36:   "qimei-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("expected shared session for same version")
	}
	if second.Env.UIN != 10087 || second.Env.AndroidID != "android-b" || second.Env.GUID != "guid-b" {
		t.Fatalf("env not updated: %+v", second.Env)
	}
	globals := second.Globals()
	if globals["uin"] != "10087" || globals["guid"] != "guid-b" || globals["qimei36"] != "qimei-b" {
		t.Fatalf("globals not updated: %+v", globals)
	}
}

func TestManagerFetchPersistsUpdatedRegisteredEnv(t *testing.T) {
	manager := newTestManager(t, true, true)
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-b",
		GUID:      "guid-b",
		Qimei36:   "qimei-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	third, err := manager.Fetch(context.Background(), env.Data{UIN: 10086}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if first != second || second != third {
		t.Fatal("expected shared session")
	}
	if third.Env.AndroidID != "android-b" || third.Env.GUID != "guid-b" || third.Env.Qimei36 != "qimei-b" {
		t.Fatalf("registered env was not persisted: %+v", third.Env)
	}
}

func TestManagerShareTokenUsesProtocolCountPool(t *testing.T) {
	cfg := &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: true,
		ShareToken:   true,
		Protocols: []config.Protocol{
			{
				Version: "9.1.16",
				Path:    "library/9.1.16",
				Qua:     "V1_AND_SQ_9.1.16_8032_YYB_D",
				Count:   3,
			},
		},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var created []*Session
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		sess := NewSkeleton(opts.Env)
		created = append(created, sess)
		return sess, nil
	}
	first, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10086,
		AndroidID: "android-a",
		GUID:      "guid-a",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10087,
		AndroidID: "android-b",
		GUID:      "guid-b",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	third, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10088,
		AndroidID: "android-c",
		GUID:      "guid-c",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	fourth, err := manager.Fetch(context.Background(), env.Data{
		UIN:       10089,
		AndroidID: "android-d",
		GUID:      "guid-d",
	}, "9.1.16")
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 3 {
		t.Fatalf("created sessions = %d, want 3", len(created))
	}
	if first == second || second == third || first == third {
		t.Fatal("expected first three shared-token fetches to use distinct pooled sessions")
	}
	if fourth != first {
		t.Fatal("expected round-robin to wrap to the first pooled session")
	}
}

func newTestManager(t *testing.T, autoRegister bool, shareToken bool) *Manager {
	t.Helper()
	cfg := &config.Config{
		InitVersion:  "9.1.16",
		AutoRegister: autoRegister,
		ShareToken:   shareToken,
		Protocols: []config.Protocol{
			{
				Version:     "9.1.16",
				Path:        "library/9.1.16",
				Qua:         "V1_AND_SQ_9.1.16_8032_YYB_D",
				PackageName: "com.tencent.mobileqq",
			},
		},
	}
	manager, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	manager.newSession = func(_ context.Context, opts Options) (*Session, error) {
		return NewSkeleton(opts.Env), nil
	}
	return manager
}

func readTestFrame(conn net.Conn) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint32(head))
	payload := make([]byte, length-4)
	_, err := io.ReadFull(conn, payload)
	return payload, err
}

func parseTestOutgoingServiceFrame(payload []byte) ([]byte, error) {
	r := bytes.NewReader(payload)
	if _, err := readTestInt32(r); err != nil {
		return nil, err
	}
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	if err := discardTestBytes(r, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength)); err != nil {
		return nil, err
	}
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	if err := discardTestBytes(r, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength)); err != nil {
		return nil, err
	}
	encrypted := make([]byte, r.Len())
	if _, err := io.ReadFull(r, encrypted); err != nil {
		return nil, err
	}
	return exchange.ParseEncryptedServicePayload(buildTestIncomingServicePayload(encrypted))
}

func buildTestIncomingServicePayload(encrypted []byte) []byte {
	var b bytes.Buffer
	writeTestInt32(&b, 10)
	b.WriteByte(2)
	b.WriteByte(0)
	writeTestBytesNoFatal(&b, []byte("0"), exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	b.Write(encrypted)
	return b.Bytes()
}

func buildTestSSOResponseService(t *testing.T, seq int32, retCode int32, command string, payload []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	writeTestInt32(&b, 4)
	writeTestInt32(&b, seq)
	writeTestInt32(&b, retCode)
	writeTestString(t, &b, "extra", exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	writeTestString(t, &b, command, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	writeTestInt32(&b, 4)
	writeTestInt32(&b, 0)
	writeTestBytes(t, &b, []byte{0x09}, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	writeTestBytes(t, &b, payload, exchange.PrefixUint32.Or(exchange.PrefixIncludeLength))
	return b.Bytes()
}

func writeTestString(t *testing.T, b *bytes.Buffer, value string, prefix exchange.Prefix) {
	t.Helper()
	writeTestBytes(t, b, []byte(value), prefix)
}

func writeTestBytes(t *testing.T, b *bytes.Buffer, value []byte, prefix exchange.Prefix) {
	t.Helper()
	if err := writeTestBytesNoFatal(b, value, prefix); err != nil {
		t.Fatal(err)
	}
}

func writeTestBytesNoFatal(b *bytes.Buffer, value []byte, prefix exchange.Prefix) error {
	length := len(value)
	if prefix&exchange.PrefixIncludeLength != 0 {
		length += prefixLength(prefix)
	}
	if err := writeTestLength(b, length, prefix); err != nil {
		return err
	}
	_, err := b.Write(value)
	return err
}

func discardTestBytes(r *bytes.Reader, prefix exchange.Prefix) error {
	length, err := readTestLength(r, prefix)
	if err != nil {
		return err
	}
	if prefix&exchange.PrefixIncludeLength != 0 {
		length -= prefixLength(prefix)
	}
	if length < 0 || length > r.Len() {
		return io.ErrUnexpectedEOF
	}
	_, err = r.Seek(int64(length), io.SeekCurrent)
	return err
}

func readTestLength(r *bytes.Reader, prefix exchange.Prefix) (int, error) {
	switch prefixLength(prefix) {
	case 0:
		return 0, nil
	case 1:
		b, err := r.ReadByte()
		return int(b), err
	case 2:
		var buf [2]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return 0, err
		}
		return int(binary.BigEndian.Uint16(buf[:])), nil
	case 4:
		v, err := readTestInt32(r)
		return int(v), err
	default:
		return 0, nil
	}
}

func readTestInt32(r io.Reader) (int32, error) {
	var buf [4]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	return int32(binary.BigEndian.Uint32(buf[:])), nil
}

func writeTestLength(b *bytes.Buffer, length int, prefix exchange.Prefix) error {
	switch prefixLength(prefix) {
	case 0:
		return nil
	case 1:
		return b.WriteByte(byte(length))
	case 2:
		var buf [2]byte
		binary.BigEndian.PutUint16(buf[:], uint16(length))
		_, err := b.Write(buf[:])
		return err
	case 4:
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(length))
		_, err := b.Write(buf[:])
		return err
	default:
		return nil
	}
}

func prefixLength(prefix exchange.Prefix) int {
	return (int(prefix) & 0b1110) >> 1
}

func writeTestInt32(b *bytes.Buffer, value int32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(value))
	b.Write(buf[:])
}

type unexpectedTestError struct {
	name  string
	value any
}

func (e unexpectedTestError) Error() string {
	return "unexpected " + e.name
}

type decodedTestField struct {
	wire   uint64
	varint uint64
	bytes  []byte
}

func decodeFields(t *testing.T, data []byte) map[int][]decodedTestField {
	t.Helper()
	out := map[int][]decodedTestField{}
	for len(data) > 0 {
		key, n := readTestVarint(data)
		if n == 0 {
			t.Fatalf("bad varint in %x", data)
		}
		data = data[n:]
		tag := int(key >> 3)
		wire := key & 7
		field := decodedTestField{wire: wire}
		switch wire {
		case 0:
			value, n := readTestVarint(data)
			if n == 0 {
				t.Fatal("bad varint value")
			}
			field.varint = value
			data = data[n:]
		case 2:
			size, n := readTestVarint(data)
			if n == 0 {
				t.Fatal("bad bytes size")
			}
			data = data[n:]
			if len(data) < int(size) {
				t.Fatalf("bytes size %d > remaining %d", size, len(data))
			}
			field.bytes = append([]byte(nil), data[:size]...)
			data = data[size:]
		default:
			t.Fatalf("unsupported wire type %d", wire)
		}
		out[tag] = append(out[tag], field)
	}
	return out
}

func readTestVarint(data []byte) (uint64, int) {
	var value uint64
	for i, b := range data {
		value |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return value, i + 1
		}
	}
	return 0, 0
}

func assertVarint(t *testing.T, fields map[int][]decodedTestField, tag int, want uint64) {
	t.Helper()
	values := fields[tag]
	if len(values) == 0 {
		t.Fatalf("missing tag %d", tag)
	}
	if values[0].wire != 0 || values[0].varint != want {
		t.Fatalf("tag %d = wire %d value %d", tag, values[0].wire, values[0].varint)
	}
}

func assertBytes(t *testing.T, fields map[int][]decodedTestField, tag int, want []byte) {
	t.Helper()
	values := fields[tag]
	if len(values) == 0 {
		t.Fatalf("missing tag %d", tag)
	}
	if values[0].wire != 2 || !bytes.Equal(values[0].bytes, want) {
		t.Fatalf("tag %d = wire %d bytes %x", tag, values[0].wire, values[0].bytes)
	}
}
