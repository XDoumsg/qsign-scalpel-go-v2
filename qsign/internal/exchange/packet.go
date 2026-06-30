package exchange

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"

	"qsign/internal/crypto/tea"
)

const (
	PrefixNone          Prefix = 0
	PrefixUint8         Prefix = 0b0010
	PrefixUint16        Prefix = 0b0100
	PrefixUint32        Prefix = 0b1000
	PrefixIncludeLength Prefix = 0b0001

	DefaultAppID = 537217916
)

type Prefix int

func (p Prefix) Or(other Prefix) Prefix {
	return p | other
}

func (p Prefix) prefixLength() int {
	return (int(p) & 0b1110) >> 1
}

func (p Prefix) includesPrefix() bool {
	return int(p)&int(PrefixIncludeLength) == 1
}

type CipherFunc func([]byte) ([]byte, error)

type SSOResponse struct {
	RetCode  int32
	Command  string
	Response []byte
	Sequence int32
	Extra    string
}

type SSORequest struct {
	Command   string
	Payload   []byte
	Sequence  int32
	AppID     int32
	AndroidID string
	Reserve   []byte
}

type SSOHeader struct {
	Sequence  int32
	AppID     int32
	Command   string
	AndroidID string
	Reserve   []byte
}

func BuildEncryptedServiceFrame(sso []byte) ([]byte, error) {
	return BuildServiceFrame(sso, func(data []byte) ([]byte, error) {
		return tea.Encrypt(data, make([]byte, 16))
	})
}

func BuildIncomingEncryptedServiceFrame(service []byte) ([]byte, error) {
	encrypted, err := tea.Encrypt(service, make([]byte, 16))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = writeBarrier(&out, PrefixUint32.Or(PrefixIncludeLength), func(payload *bytes.Buffer) error {
		writeInt32(payload, 10)
		payload.WriteByte(2)
		payload.WriteByte(0)
		if err := writeString(payload, "0", PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		payload.Write(encrypted)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func ParseEncryptedServicePayload(payload []byte) ([]byte, error) {
	return ParseServicePayload(payload, func(data []byte) ([]byte, error) {
		return tea.Decrypt(data, make([]byte, 16))
	})
}

func BuildSSO(req SSORequest) ([]byte, error) {
	appID := req.AppID
	if appID == 0 {
		appID = DefaultAppID
	}
	var out bytes.Buffer
	if err := writeBarrier(&out, PrefixUint32.Or(PrefixIncludeLength), func(header *bytes.Buffer) error {
		writeInt32(header, req.Sequence)
		writeInt32(header, appID)
		writeInt32(header, appID)
		header.Write([]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00})
		if err := writeBytes(header, nil, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		if err := writeString(header, req.Command, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		if err := writeBytes(header, nil, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		if err := writeString(header, req.AndroidID, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		if err := writeBytes(header, nil, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		if err := writeString(header, "||", PrefixUint16.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		return writeBytes(header, req.Reserve, PrefixUint32.Or(PrefixIncludeLength))
	}); err != nil {
		return nil, err
	}
	if err := writeBytes(&out, req.Payload, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func BuildServiceFrame(sso []byte, encrypt CipherFunc) ([]byte, error) {
	encrypted := sso
	authFlag := byte(0)
	if encrypt != nil {
		var err error
		encrypted, err = encrypt(sso)
		if err != nil {
			return nil, err
		}
		authFlag = 2
	}
	var out bytes.Buffer
	err := writeBarrier(&out, PrefixUint32.Or(PrefixIncludeLength), func(service *bytes.Buffer) error {
		writeInt32(service, 10)
		service.WriteByte(authFlag)
		if err := writeBytes(service, nil, PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		service.WriteByte(0)
		if err := writeString(service, "0", PrefixUint32.Or(PrefixIncludeLength)); err != nil {
			return err
		}
		service.Write(encrypted)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func SplitServiceFrame(frame []byte) ([]byte, error) {
	r := newReader(frame)
	length, err := r.readLength(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return nil, err
	}
	if length != r.remaining() {
		return nil, fmt.Errorf("service frame length = %d, remaining = %d", length, r.remaining())
	}
	return r.readBytesN(length)
}

func ParseServicePayload(payload []byte, decrypt CipherFunc) ([]byte, error) {
	r := newReader(payload)
	protocol, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	authFlag, err := r.readByte()
	if err != nil {
		return nil, err
	}
	if _, err := r.readByte(); err != nil {
		return nil, err
	}
	if _, err := r.readString(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return nil, err
	}
	if protocol != 10 && protocol != 11 {
		return nil, fmt.Errorf("unrecognized protocol: %d", protocol)
	}
	encrypted, err := r.readBytesN(r.remaining())
	if err != nil {
		return nil, err
	}
	switch authFlag {
	case 0:
		return encrypted, nil
	case 1:
		return nil, fmt.Errorf("unsupported auth flag: %d", authFlag)
	case 2:
		if decrypt == nil {
			return nil, fmt.Errorf("decrypt function is required for auth flag 2")
		}
		return decrypt(encrypted)
	default:
		return nil, fmt.Errorf("unrecognized auth flag: %d", authFlag)
	}
}

func ParseSSO(service []byte) (SSOResponse, error) {
	r := newReader(service)
	if _, err := r.readUint32(); err != nil {
		return SSOResponse{}, err
	}
	sequence, err := r.readUint32()
	if err != nil {
		return SSOResponse{}, err
	}
	retCode, err := r.readInt32()
	if err != nil {
		return SSOResponse{}, err
	}
	extra, err := r.readString(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOResponse{}, err
	}
	command, err := r.readString(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOResponse{}, err
	}
	msgCookieLength, err := r.readInt32()
	if err != nil {
		return SSOResponse{}, err
	}
	if msgCookieLength < 4 {
		return SSOResponse{}, fmt.Errorf("invalid msg cookie length: %d", msgCookieLength)
	}
	if _, err := r.readBytesN(int(msgCookieLength - 4)); err != nil {
		return SSOResponse{}, err
	}
	compressed, err := r.readInt32()
	if err != nil {
		return SSOResponse{}, err
	}
	if _, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return SSOResponse{}, err
	}
	payload, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOResponse{}, err
	}
	if compressed == 1 {
		payload, err = gunzip(payload)
		if err != nil {
			return SSOResponse{}, err
		}
	}
	resp := SSOResponse{
		RetCode:  retCode,
		Command:  command,
		Response: payload,
		Sequence: int32(sequence),
	}
	if retCode != 0 {
		resp.Extra = extra
	}
	return resp, nil
}

func ParseSSORequest(service []byte) (SSOHeader, []byte, error) {
	r := newReader(service)
	headerBytes, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOHeader{}, nil, err
	}
	payload, err := r.readBytes(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOHeader{}, nil, err
	}
	hr := newReader(headerBytes)
	seq, err := hr.readUint32()
	if err != nil {
		return SSOHeader{}, nil, err
	}
	appID, err := hr.readUint32()
	if err != nil {
		return SSOHeader{}, nil, err
	}
	if _, err := hr.readUint32(); err != nil {
		return SSOHeader{}, nil, err
	}
	if _, err := hr.readBytesN(12); err != nil {
		return SSOHeader{}, nil, err
	}
	if _, err := hr.readBytes(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return SSOHeader{}, nil, err
	}
	command, err := hr.readString(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOHeader{}, nil, err
	}
	if _, err := hr.readBytes(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return SSOHeader{}, nil, err
	}
	androidID, err := hr.readString(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOHeader{}, nil, err
	}
	if _, err := hr.readBytes(PrefixUint32.Or(PrefixIncludeLength)); err != nil {
		return SSOHeader{}, nil, err
	}
	if _, err := hr.readString(PrefixUint16.Or(PrefixIncludeLength)); err != nil {
		return SSOHeader{}, nil, err
	}
	reserve, err := hr.readBytes(PrefixUint32.Or(PrefixIncludeLength))
	if err != nil {
		return SSOHeader{}, nil, err
	}
	return SSOHeader{
		Sequence:  int32(seq),
		AppID:     int32(appID),
		Command:   command,
		AndroidID: androidID,
		Reserve:   reserve,
	}, payload, nil
}

func writeString(w *bytes.Buffer, value string, prefix Prefix) error {
	return writeBytes(w, []byte(value), prefix)
}

func writeBytes(w *bytes.Buffer, value []byte, prefix Prefix) error {
	if err := writeLength(w, len(value), prefix); err != nil {
		return err
	}
	w.Write(value)
	return nil
}

func writeBarrier(w *bytes.Buffer, prefix Prefix, fn func(*bytes.Buffer) error) error {
	var inner bytes.Buffer
	if err := fn(&inner); err != nil {
		return err
	}
	if err := writeLength(w, inner.Len(), prefix); err != nil {
		return err
	}
	w.Write(inner.Bytes())
	return nil
}

func writeLength(w *bytes.Buffer, length int, prefix Prefix) error {
	prefixLength := prefix.prefixLength()
	writtenLength := length
	if prefix.includesPrefix() {
		writtenLength += prefixLength
	}
	switch prefixLength {
	case 0:
		return nil
	case 1:
		if writtenLength > 0xff {
			return fmt.Errorf("length %d overflows uint8", writtenLength)
		}
		w.WriteByte(byte(writtenLength))
	case 2:
		if writtenLength > 0xffff {
			return fmt.Errorf("length %d overflows uint16", writtenLength)
		}
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(writtenLength))
		w.Write(b[:])
	case 4:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(writtenLength))
		w.Write(b[:])
	default:
		return fmt.Errorf("unsupported prefix length: %d", prefixLength)
	}
	return nil
}

func writeInt32(w *bytes.Buffer, value int32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(value))
	w.Write(b[:])
}

type reader struct {
	data []byte
	off  int
}

func newReader(data []byte) *reader {
	return &reader{data: data}
}

func (r *reader) remaining() int {
	return len(r.data) - r.off
}

func (r *reader) readByte() (byte, error) {
	if r.remaining() < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	b := r.data[r.off]
	r.off++
	return b, nil
}

func (r *reader) readUint32() (uint32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	value := binary.BigEndian.Uint32(r.data[r.off:])
	r.off += 4
	return value, nil
}

func (r *reader) readInt32() (int32, error) {
	value, err := r.readUint32()
	return int32(value), err
}

func (r *reader) readString(prefix Prefix) (string, error) {
	data, err := r.readBytes(prefix)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (r *reader) readBytes(prefix Prefix) ([]byte, error) {
	length, err := r.readLength(prefix)
	if err != nil {
		return nil, err
	}
	return r.readBytesN(length)
}

func (r *reader) readBytesN(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("negative length: %d", length)
	}
	if r.remaining() < length {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.data[r.off : r.off+length]
	r.off += length
	return out, nil
}

func (r *reader) readLength(prefix Prefix) (int, error) {
	prefixLength := prefix.prefixLength()
	var writtenLength int
	switch prefixLength {
	case 0:
		return 0, nil
	case 1:
		value, err := r.readByte()
		if err != nil {
			return 0, err
		}
		writtenLength = int(value)
	case 2:
		if r.remaining() < 2 {
			return 0, io.ErrUnexpectedEOF
		}
		writtenLength = int(binary.BigEndian.Uint16(r.data[r.off:]))
		r.off += 2
	case 4:
		value, err := r.readUint32()
		if err != nil {
			return 0, err
		}
		writtenLength = int(value)
	default:
		return 0, fmt.Errorf("unsupported prefix length: %d", prefixLength)
	}
	if prefix.includesPrefix() {
		writtenLength -= prefixLength
	}
	if writtenLength < 0 {
		return 0, fmt.Errorf("invalid included length: %d", writtenLength)
	}
	return writtenLength, nil
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}
