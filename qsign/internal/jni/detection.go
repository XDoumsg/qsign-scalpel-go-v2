package jni

import (
	"encoding/hex"
	"strings"
)

type DetectionResult struct {
	Type     string `json:"type"`
	CheckVal string `json:"checkVal"`
	XorVal   string `json:"xorVal"`
	MaskVal  string `json:"maskVal"`
	BitVal   string `json:"bitVal"`
}

func detectTransform(data []byte, version string) *DetectionResult {
	rule, ok := detectionRuleForVersion(version)
	if !ok {
		return nil
	}
	index := indexOfBytes(data, rule.version)
	if index < 0 || index+3+len(rule.correction) > len(data) {
		return nil
	}
	check := append([]byte(nil), data[index+3:index+3+len(rule.correction)]...)
	xor := append([]byte(nil), check...)
	for i := range xor {
		xor[i] ^= data[index+2]
	}
	mask := append([]byte(nil), xor...)
	for i := range mask {
		mask[i] ^= rule.mask[i]
	}
	return &DetectionResult{
		Type:     "qsign/internal/jni.DetectionResult",
		CheckVal: hex.EncodeToString(check),
		XorVal:   hex.EncodeToString(xor),
		MaskVal:  hex.EncodeToString(mask),
		BitVal:   hex.EncodeToString(mask),
	}
}

func DetectMemcpy(data []byte) *DetectionResult {
	if len(data) != 64 {
		return nil
	}
	if len(data) < 3 || data[len(data)-3] != 0x0a || data[len(data)-2] != 0x21 || data[len(data)-1] != 0x3c {
		return nil
	}
	checkValIndex := int(data[0]>>4) + 4 + 1
	length := 14
	if checkValIndex+length > len(data) {
		return nil
	}
	interval := append([]byte(nil), data...)
	key := data[0] & 0x0f
	for i := range interval {
		interval[i] ^= key
	}
	bytes := append([]byte(nil), interval[checkValIndex:checkValIndex+length]...)
	normalizeMemcpyDetectionMask(bytes)
	return &DetectionResult{
		Type:     "qsign/internal/jni.DetectionResult",
		CheckVal: hex.EncodeToString(data),
		XorVal:   hex.EncodeToString(interval),
		MaskVal:  hex.EncodeToString(bytes),
		BitVal:   hex.EncodeToString(bytes),
	}
}

func normalizeMemcpyDetectionMask(mask []byte) {
	// These bits are emulator/loader artifacts documented in
	// KQUnidbg/QSEC_MASK_BIT_DETECTION.md, not target-side signal.
	if len(mask) > 4 {
		mask[4] &^= 0x01
	}
	if len(mask) > 7 {
		mask[7] |= 0xd0
	}
	if len(mask) > 10 {
		mask[10] &^= 0x04
	}
	if len(mask) > 12 {
		mask[12] &^= 0x10
	}
}

func bitString(data []byte) string {
	var b strings.Builder
	for _, value := range data {
		for i := 7; i >= 0; i-- {
			if (value>>i)&1 == 1 {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		b.WriteByte(' ')
	}
	return b.String()
}

type detectionRule struct {
	version      []byte
	correction   []byte
	mask         []byte
	startVersion string
	endVersion   string
}

func detectionRuleForVersion(version string) (detectionRule, bool) {
	for _, rule := range detectionRules() {
		if versionInKotlinRange(version, rule.startVersion, rule.endVersion) {
			return rule, true
		}
	}
	return detectionRule{}, false
}

func detectionRules() []detectionRule {
	emptyMask := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	fDetection := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00}
	bDetection := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
	return []detectionRule{
		{version: []byte{0x01, 0x15}, correction: fDetection, mask: []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0xc0, 0xad, 0x00}, startVersion: "9.1.10", endVersion: "9.1.5"},
		{version: []byte{0x01, 0x13}, correction: fDetection, mask: emptyMask, startVersion: "9.1.0", endVersion: "9.1.0"},
		{version: []byte{0x01, 0x11}, correction: bDetection, mask: emptyMask, startVersion: "9.0.95", endVersion: "9.0.95"},
		{version: []byte{0x01, 0x10}, correction: bDetection, mask: emptyMask, startVersion: "9.0.90", endVersion: "9.0.90"},
		{version: []byte{0x01, 0x0f}, correction: bDetection, mask: emptyMask, startVersion: "9.0.56", endVersion: "9.0.85"},
		{version: []byte{0x01, 0x0e}, correction: bDetection, mask: emptyMask, startVersion: "8.9.68", endVersion: "8.9.68"},
		{version: []byte{0x01, 0x65}, correction: bDetection, mask: emptyMask, startVersion: "3.5.8", endVersion: "3.5.8"},
	}
}

func versionInKotlinRange(version, start, end string) bool {
	return compareVersion(start, version) >= 0 && compareVersion(end, version) <= 0
}

func compareVersion(left, right string) int {
	leftParts := parseDetectionVersion(left)
	rightParts := parseDetectionVersion(right)
	n := len(leftParts)
	if len(rightParts) > n {
		n = len(rightParts)
	}
	for i := 0; i < n; i++ {
		var l, r int
		if i < len(leftParts) {
			l = leftParts[i]
		}
		if i < len(rightParts) {
			r = rightParts[i]
		}
		if l < r {
			return -1
		}
		if l > r {
			return 1
		}
	}
	return 0
}

func parseDetectionVersion(value string) []int {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ".")
	out := make([]int, len(parts))
	for i, part := range parts {
		for _, r := range part {
			if r < '0' || r > '9' {
				break
			}
			out[i] = out[i]*10 + int(r-'0')
		}
	}
	return out
}

func indexOfBytes(data []byte, needle []byte) int {
	if len(needle) == 0 || len(data) < len(needle) {
		return -1
	}
	for i := 0; i <= len(data)-len(needle); i++ {
		if string(data[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}
