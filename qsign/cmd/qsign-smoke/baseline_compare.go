package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/sisi0318/gonidbg/dvm"
	"qsign/internal/runtime"
)

func comparePackets(baseline []packetJSON, output []packetJSON) []packetDiff {
	n := len(baseline)
	if len(output) > n {
		n = len(output)
	}
	diffs := make([]packetDiff, 0, n)
	for i := 0; i < n; i++ {
		var b, o packetJSON
		if i < len(baseline) {
			b = baseline[i]
		}
		if i < len(output) {
			o = output[i]
		}
		diff := packetDiff{
			Index:              i,
			CmdMatches:         b.Cmd == o.Cmd,
			CallbackIDMatches:  b.CallbackID == o.CallbackID,
			DataMatches:        b.DataHex == o.DataHex,
			BaselineDataLength: hexByteLen(b.DataHex),
			OutputDataLength:   hexByteLen(o.DataHex),
			FirstDataDiffByte:  firstDiffByte(b.DataHex, o.DataHex),
			BaselineDataSHA256: sha256HexBytes(b.DataHex),
			OutputDataSHA256:   sha256HexBytes(o.DataHex),
			BaselineDataPrefix: prefix(b.DataHex, 96),
			OutputDataPrefix:   prefix(o.DataHex, 96),
		}
		if !diff.CmdMatches || !diff.CallbackIDMatches || !diff.DataMatches {
			diffs = append(diffs, diff)
		}
	}
	return diffs
}

func packetsMatch(diffs []packetDiff) bool {
	return len(diffs) == 0
}

func randomReadCount(value any) int {
	switch typed := value.(type) {
	case []runtime.RandomRead:
		return len(typed)
	case []any:
		return len(typed)
	default:
		return 0
	}
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func sha256HexBytes(value string) string {
	data, err := hex.DecodeString(value)
	if err != nil {
		return sha256Hex(value)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func summarizeHex(value string, prefixSize int) *hexSummary {
	bytes, err := hex.DecodeString(value)
	if err != nil {
		return &hexSummary{
			ByteLength: hexByteLen(value),
			SHA256:     sha256Hex(value),
			PrefixHex:  prefix(value, prefixSize),
		}
	}
	sum := sha256.Sum256(bytes)
	return &hexSummary{
		ByteLength: len(bytes),
		SHA256:     hex.EncodeToString(sum[:]),
		PrefixHex:  prefix(value, prefixSize),
	}
}

func summarizeGlobalBytes(value any, prefixSize int) *hexSummary {
	switch typed := value.(type) {
	case []byte:
		return summarizeBytes(typed, prefixSize)
	case *dvm.Object:
		if typed != nil {
			if data, ok := typed.Value.([]byte); ok {
				return summarizeBytes(data, prefixSize)
			}
		}
		return nil
	default:
		return nil
	}
}

func summarizeBytes(data []byte, prefixSize int) *hexSummary {
	sum := sha256.Sum256(data)
	hexValue := hex.EncodeToString(data)
	return &hexSummary{
		ByteLength: len(data),
		SHA256:     hex.EncodeToString(sum[:]),
		PrefixHex:  prefix(hexValue, prefixSize),
	}
}

func hexByteLen(value string) int {
	return len(value) / 2
}

func firstDiffByte(left, right string) int {
	n := len(left)
	if len(right) < n {
		n = len(right)
	}
	for i := 0; i < n; i += 2 {
		end := i + 2
		if end > n {
			end = n
		}
		if left[i:end] != right[i:end] {
			return i / 2
		}
	}
	if len(left) != len(right) {
		return n / 2
	}
	return -1
}

func firstDiffChar(left, right string) int {
	n := len(left)
	if len(right) < n {
		n = len(right)
	}
	for i := 0; i < n; i++ {
		if left[i] != right[i] {
			return i
		}
	}
	if len(left) != len(right) {
		return n
	}
	return -1
}

func prefix(value string, size int) string {
	if len(value) <= size {
		return value
	}
	return value[:size]
}

func canonicalJSON(value any) string {
	if value == nil {
		return "null"
	}
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprintf("%v", value)
	}
	return string(data)
}
