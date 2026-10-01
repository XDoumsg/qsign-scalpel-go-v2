package emulator

import (
	"fmt"
	"unicode/utf16"
)

// JNI encodes UTF-16 units separately, including surrogate pairs and NUL.
func encodeModifiedUTF8(s string) []byte {
	return encodeModifiedUTF8Units(utf16.Encode([]rune(s)))
}

func encodeModifiedUTF8Units(units []uint16) []byte {
	var out []byte
	for _, u := range units {
		switch {
		case u != 0 && u < 0x80:
			out = append(out, byte(u))
		case u < 0x800:
			out = append(out, 0xc0|byte(u>>6), 0x80|byte(u&63))
		default:
			out = append(out, 0xe0|byte(u>>12), 0x80|byte((u>>6)&63), 0x80|byte(u&63))
		}
	}
	return out
}

// The current VM stores Go strings, so unpaired UTF-16 surrogates are rejected
// rather than silently replaced. Supporting those requires a UTF-16 object type.
func decodeModifiedUTF8(s string) (string, error) {
	var units []uint16
	for i := 0; i < len(s); {
		b := s[i]
		var u uint16
		n := 1
		switch {
		case b > 0 && b < 128:
			u = uint16(b)
		case b&0xe0 == 0xc0 && i+1 < len(s) && s[i+1]&0xc0 == 0x80:
			n = 2
			u = uint16(b&31)<<6 | uint16(s[i+1]&63)
			if u < 128 && !(b == 0xc0 && s[i+1] == 0x80) {
				return "", fmt.Errorf("overlong modified UTF-8")
			}
		case b&0xf0 == 0xe0 && i+2 < len(s) && s[i+1]&0xc0 == 0x80 && s[i+2]&0xc0 == 0x80:
			n = 3
			u = uint16(b&15)<<12 | uint16(s[i+1]&63)<<6 | uint16(s[i+2]&63)
			if u < 0x800 {
				return "", fmt.Errorf("overlong modified UTF-8")
			}
		default:
			return "", fmt.Errorf("invalid modified UTF-8")
		}
		units = append(units, u)
		i += n
	}
	for i := 0; i < len(units); i++ {
		if units[i] >= 0xd800 && units[i] <= 0xdbff {
			if i+1 >= len(units) || units[i+1] < 0xdc00 || units[i+1] > 0xdfff {
				return "", fmt.Errorf("unpaired surrogate")
			}
			i++
		} else if units[i] >= 0xdc00 && units[i] <= 0xdfff {
			return "", fmt.Errorf("unpaired surrogate")
		}
	}
	return string(utf16.Decode(units)), nil
}
