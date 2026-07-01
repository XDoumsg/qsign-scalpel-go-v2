package exchange

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func TestClientSendDispatchesResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		frame, err := readFrame(conn)
		if err != nil {
			serverDone <- err
			return
		}
		service, err := parseOutgoingEncryptedServiceFrame(frame)
		if err != nil {
			serverDone <- err
			return
		}
		header, payload, err := ParseSSORequest(service)
		if err != nil {
			serverDone <- err
			return
		}
		t.Logf("server received sso request seq=%d appID=%d cmd=%s androidID=%s payload=%x reserve=%x",
			header.Sequence, header.AppID, header.Command, header.AndroidID, payload, header.Reserve)
		if header.Sequence != 0x10000 || header.AppID != 537253687 || header.Command != "wtlogin.login" || header.AndroidID != "android-id" {
			serverDone <- errUnexpected("header", header)
			return
		}
		if !bytes.Equal(header.Reserve, []byte{0x09, 0x09}) {
			serverDone <- errUnexpected("reserve", header.Reserve)
			return
		}
		if !bytes.Equal(payload, []byte{0x0a, 0x0b}) {
			serverDone <- errUnexpected("payload", payload)
			return
		}
		responseService := buildSSOResponseService(t, header.Sequence, 0, header.Command, []byte{0xca, 0xfe}, false)
		responseFrame, err := BuildIncomingEncryptedServiceFrame(responseService)
		if err != nil {
			serverDone <- err
			return
		}
		_, err = conn.Write(responseFrame)
		serverDone <- err
	}()

	client := NewClient(ClientOptions{
		Addr:      listener.Addr().String(),
		Sequence:  0x10000,
		AppID:     537253687,
		AndroidID: "android-id",
		Reserve: func(ctx context.Context, command string, payload []byte, sequence int32) ([]byte, error) {
			if command != "wtlogin.login" || sequence != 0x10000 || !bytes.Equal(payload, []byte{0x0a, 0x0b}) {
				t.Fatalf("reserve args: command=%s sequence=%d payload=%x", command, sequence, payload)
			}
			return []byte{0x09, 0x09}, nil
		},
		WriteLimit: time.Second,
	})
	defer client.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := client.Send(ctx, "wtlogin.login", []byte{0x0a, 0x0b})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("client received sso response seq=%d ret=%d cmd=%s response=%x extra=%q",
		resp.Sequence, resp.RetCode, resp.Command, resp.Response, resp.Extra)
	if resp.Sequence != 0x10000 || resp.Command != "wtlogin.login" || !bytes.Equal(resp.Response, []byte{0xca, 0xfe}) {
		t.Fatalf("response = %+v payload=%x", resp, resp.Response)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestClientSendHonorsContextWithoutResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	client := NewClient(ClientOptions{Addr: listener.Addr().String(), Sequence: 1})
	defer client.Disconnect()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = client.Send(ctx, "cmd", []byte{1})
	if err == nil {
		t.Fatal("expected context timeout")
	}
	if conn := <-accepted; conn != nil {
		_ = conn.Close()
	}
}

func parseOutgoingEncryptedServiceFrame(payload []byte) ([]byte, error) {
	r := newReader(payload)
	if _, err := r.readUint32(); err != nil {
		return nil, err
	}
	if _, err := r.readByte(); err != nil {
		return nil, err
	}
	if _, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return nil, err
	}
	if _, err := r.readByte(); err != nil {
		return nil, err
	}
	if _, err := r.readString(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return nil, err
	}
	encrypted, err := r.readBytesN(r.remaining())
	if err != nil {
		return nil, err
	}
	return ParseEncryptedServicePayload(buildIncomingServicePayloadForClientTest(2, encrypted))
}

func buildIncomingServicePayloadForClientTest(authFlag byte, encrypted []byte) []byte {
	var b bytes.Buffer
	writeInt32(&b, 10)
	b.WriteByte(authFlag)
	b.WriteByte(0)
	_ = writeString(&b, "0", PrefixUint32.Or(PrefixIncludeLength))
	b.Write(encrypted)
	return b.Bytes()
}

type unexpectedError struct {
	name  string
	value any
}

func errUnexpected(name string, value any) error {
	return unexpectedError{name: name, value: value}
}

func (e unexpectedError) Error() string {
	return "unexpected " + e.name
}
