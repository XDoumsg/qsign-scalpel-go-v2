package exchange

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"testing"

	"qsign/internal/crypto/tea"
)

func TestPrefixStringRoundTripIncludesPrefixLength(t *testing.T) {
	var b bytes.Buffer
	prefix := PrefixUint32.Or(PrefixIncludeLength)
	if err := writeString(&b, "wtlogin.login", prefix); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(b.Bytes()[:4]); got != uint32(len("wtlogin.login")+4) {
		t.Fatalf("written length = %d", got)
	}
	r := newReader(b.Bytes())
	value, err := r.readString(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if value != "wtlogin.login" {
		t.Fatalf("value = %q", value)
	}
}

func TestBuildSSOShape(t *testing.T) {
	sso, err := BuildSSO(SSORequest{
		Command:   "wtlogin.login",
		Payload:   []byte{0x0a, 0x0b},
		Sequence:  10001,
		AndroidID: "fa88ca2833f243c5",
		Reserve:   []byte{0x01, 0x02, 0x03},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := newReader(sso)
	header, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, []byte{0x0a, 0x0b}) {
		t.Fatalf("payload = %x", payload)
	}
	hr := newReader(header)
	seq, err := hr.readUint32()
	if err != nil {
		t.Fatal(err)
	}
	if seq != 10001 {
		t.Fatalf("seq = %d", seq)
	}
	appID, err := hr.readUint32()
	if err != nil {
		t.Fatal(err)
	}
	if appID != DefaultAppID {
		t.Fatalf("appID = %d", appID)
	}
}

func TestBuildServiceFrameAndSplit(t *testing.T) {
	frame, err := BuildServiceFrame([]byte{1, 2, 3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := SplitServiceFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	r := newReader(payload)
	protocol, err := r.readUint32()
	if err != nil {
		t.Fatal(err)
	}
	if protocol != 10 {
		t.Fatalf("protocol = %d", protocol)
	}
	authFlag, err := r.readByte()
	if err != nil {
		t.Fatal(err)
	}
	if authFlag != 0 {
		t.Fatalf("authFlag = %d", authFlag)
	}
}

func TestBuildEncryptedServiceFrameRoundTrip(t *testing.T) {
	frame, err := BuildEncryptedServiceFrame([]byte("sso-body"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := SplitServiceFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	r := newReader(payload)
	if protocol, err := r.readUint32(); err != nil || protocol != 10 {
		t.Fatalf("protocol = %d, err = %v", protocol, err)
	}
	if authFlag, err := r.readByte(); err != nil || authFlag != 2 {
		t.Fatalf("authFlag = %d, err = %v", authFlag, err)
	}
	if _, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.readByte(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.readString(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	encrypted, err := r.readBytesN(r.remaining())
	if err != nil {
		t.Fatal(err)
	}
	service, err := tea.Decrypt(encrypted, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	if string(service) != "sso-body" {
		t.Fatalf("service = %q", service)
	}
}

func TestParseServicePayloadAuthFlagZero(t *testing.T) {
	payload := buildIncomingServicePayload(t, 0, []byte{0xaa, 0xbb})
	service, err := ParseServicePayload(payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(service, []byte{0xaa, 0xbb}) {
		t.Fatalf("service = %x", service)
	}
}

func TestParseServicePayloadAuthFlagTwoUsesDecrypt(t *testing.T) {
	payload := buildIncomingServicePayload(t, 2, []byte{0xaa, 0xbb})
	service, err := ParseServicePayload(payload, func(data []byte) ([]byte, error) {
		if !bytes.Equal(data, []byte{0xaa, 0xbb}) {
			t.Fatalf("decrypt input = %x", data)
		}
		return []byte{0x01, 0x02}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(service, []byte{0x01, 0x02}) {
		t.Fatalf("service = %x", service)
	}
}

func TestParseEncryptedServicePayload(t *testing.T) {
	encrypted, err := tea.Encrypt([]byte("incoming-sso"), make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	payload := buildIncomingServicePayload(t, 2, encrypted)
	service, err := ParseEncryptedServicePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(service) != "incoming-sso" {
		t.Fatalf("service = %q", service)
	}
}

func TestParseSSO(t *testing.T) {
	service := buildSSOResponseService(t, 10001, 0, "wtlogin.login", []byte{0x01, 0x02}, false)
	resp, err := ParseSSO(service)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Sequence != 10001 || resp.RetCode != 0 || resp.Command != "wtlogin.login" {
		t.Fatalf("response = %+v", resp)
	}
	if !bytes.Equal(resp.Response, []byte{0x01, 0x02}) {
		t.Fatalf("payload = %x", resp.Response)
	}
	if resp.Extra != "" {
		t.Fatalf("extra = %q", resp.Extra)
	}
}

func TestParseSSOGzipPayload(t *testing.T) {
	service := buildSSOResponseService(t, 10001, 0, "wtlogin.login", []byte("hello"), true)
	resp, err := ParseSSO(service)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Response) != "hello" {
		t.Fatalf("payload = %q", resp.Response)
	}
}

func buildIncomingServicePayload(t *testing.T, authFlag byte, encrypted []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	writeInt32(&b, 10)
	b.WriteByte(authFlag)
	b.WriteByte(0)
	if err := writeString(&b, "0", PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	b.Write(encrypted)
	return b.Bytes()
}

func buildSSOResponseService(t *testing.T, seq int32, retCode int32, command string, payload []byte, compressed bool) []byte {
	t.Helper()
	if compressed {
		var zipped bytes.Buffer
		zw := gzip.NewWriter(&zipped)
		if _, err := zw.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		payload = zipped.Bytes()
	}
	var b bytes.Buffer
	writeInt32(&b, 4)
	writeInt32(&b, seq)
	writeInt32(&b, retCode)
	if err := writeString(&b, "extra", PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	if err := writeString(&b, command, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	writeInt32(&b, 4)
	if compressed {
		writeInt32(&b, 1)
	} else {
		writeInt32(&b, 0)
	}
	if err := writeBytes(&b, []byte{0x09}, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	if err := writeBytes(&b, payload, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
