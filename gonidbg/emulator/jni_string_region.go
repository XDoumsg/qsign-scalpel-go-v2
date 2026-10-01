package emulator

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

func jniStringRegion(s string, start, length int32, modified bool) ([]byte, error) {
	units := utf16.Encode([]rune(s))
	// Widen before addition: jsize overflow must not become a slice panic.
	end := int64(start) + int64(length)
	if start < 0 || length < 0 || end > int64(len(units)) {
		return nil, fmt.Errorf("string region start=%d length=%d exceeds %d UTF-16 units", start, length, len(units))
	}
	units = units[int(start):int(end)]
	if modified {
		return encodeModifiedUTF8Units(units), nil
	}
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return out, nil
}
