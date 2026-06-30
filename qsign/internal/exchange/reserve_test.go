package exchange

import (
	"bytes"
	"testing"

	"qsign/internal/sign"
)

func TestBuildSSOReserveEncodesSignResult(t *testing.T) {
	reserve := BuildSSOReserve(sign.Result{
		Sign:  []byte{0x01, 0x02},
		Token: []byte{0x03},
		Extra: []byte{0x04, 0x05, 0x06},
	})
	fields := decodeFields(t, reserve)
	assertVarint(t, fields, 9, 0)
	assertVarint(t, fields, 11, 2052)
	assertBytes(t, fields, 12, []byte{})
	assertVarint(t, fields, 19, 1)
	assertVarint(t, fields, 20, 1)
	assertVarint(t, fields, 26, 100)
	assertVarint(t, fields, 28, 3)

	nested := fields[24]
	if len(nested) != 3 {
		t.Fatalf("tag 24 count = %d", len(nested))
	}
	assertBytes(t, decodeFields(t, nested[0].bytes), 1, []byte{0x01, 0x02})
	assertBytes(t, decodeFields(t, nested[1].bytes), 2, []byte{0x03})
	assertBytes(t, decodeFields(t, nested[2].bytes), 3, []byte{0x04, 0x05, 0x06})
}

type decodedField struct {
	wire   uint64
	varint uint64
	bytes  []byte
}

func decodeFields(t *testing.T, data []byte) map[int][]decodedField {
	t.Helper()
	out := map[int][]decodedField{}
	for len(data) > 0 {
		key, n := readVarint(data)
		if n == 0 {
			t.Fatalf("bad varint in %x", data)
		}
		data = data[n:]
		tag := int(key >> 3)
		wire := key & 7
		field := decodedField{wire: wire}
		switch wire {
		case 0:
			value, n := readVarint(data)
			if n == 0 {
				t.Fatalf("bad varint value")
			}
			field.varint = value
			data = data[n:]
		case 2:
			size, n := readVarint(data)
			if n == 0 {
				t.Fatalf("bad bytes size")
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

func readVarint(data []byte) (uint64, int) {
	var value uint64
	for i, b := range data {
		value |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return value, i + 1
		}
	}
	return 0, 0
}

func assertVarint(t *testing.T, fields map[int][]decodedField, tag int, want uint64) {
	t.Helper()
	values := fields[tag]
	if len(values) == 0 {
		t.Fatalf("missing tag %d", tag)
	}
	if values[0].wire != 0 || values[0].varint != want {
		t.Fatalf("tag %d = wire %d value %d", tag, values[0].wire, values[0].varint)
	}
}

func assertBytes(t *testing.T, fields map[int][]decodedField, tag int, want []byte) {
	t.Helper()
	values := fields[tag]
	if len(values) == 0 {
		t.Fatalf("missing tag %d", tag)
	}
	if values[0].wire != 2 || !bytes.Equal(values[0].bytes, want) {
		t.Fatalf("tag %d = wire %d bytes %x", tag, values[0].wire, values[0].bytes)
	}
}
