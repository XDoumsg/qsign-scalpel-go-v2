package session

import (
	"bytes"
	"encoding/binary"
	"io"
	"qsign/internal/exchange"
	"testing"
)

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

func (e unexpectedTestError) Error() string {
	return "unexpected " + e.name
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
