package jni

import "testing"

func TestDetectTransformBitValUsesMaskHex(t *testing.T) {
	data := []byte{0x99, 0x01, 0x15, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	detection := detectTransform(data, "9.1.10")
	if detection == nil {
		t.Fatal("expected detection")
	}
	if detection.BitVal != detection.MaskVal {
		t.Fatalf("BitVal = %q", detection.BitVal)
	}
}

func TestDetectionRulesMatchKotlinVersionTable(t *testing.T) {
	cases := []struct {
		version     string
		ruleVersion []byte
	}{
		{"9.1.10", []byte{0x01, 0x15}},
		{"9.1.5", []byte{0x01, 0x15}},
		{"9.1.0", []byte{0x01, 0x13}},
		{"9.0.95", []byte{0x01, 0x11}},
		{"9.0.90", []byte{0x01, 0x10}},
		{"8.9.68", []byte{0x01, 0x0e}},
		{"3.5.8", []byte{0x01, 0x65}},
	}
	for _, tc := range cases {
		rule, ok := detectionRuleForVersion(tc.version)
		if !ok {
			t.Fatalf("%s missing rule", tc.version)
		}
		if string(rule.version) != string(tc.ruleVersion) {
			t.Fatalf("%s rule = %x, want %x", tc.version, rule.version, tc.ruleVersion)
		}
	}
	for _, version := range []string{"9.1.16", "9.1.4", "9.0.89", "9.0.85", "9.0.56", "3.5.7", ""} {
		if rule, ok := detectionRuleForVersion(version); ok {
			t.Fatalf("%s unexpected rule %+v", version, rule)
		}
	}
}

func TestDetectTransformUsesVersionSpecificRule(t *testing.T) {
	data := []byte{0x01, 0x13, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	if detection := detectTransform(data, "9.1.10"); detection != nil {
		t.Fatalf("9.1.10 should not match 9.1.0 marker: %+v", detection)
	}
	detection := detectTransform(data, "9.1.0")
	if detection == nil {
		t.Fatal("expected 9.1.0 detection")
	}
	if detection.CheckVal != "bbccddeeff001122334455" {
		t.Fatalf("checkVal = %q", detection.CheckVal)
	}
}

func TestDetectMemcpyBitValMatchesKotlinHexField(t *testing.T) {
	data := make([]byte, 64)
	data[0] = 0x01
	for i := 1; i < 61; i++ {
		data[i] = byte(i)
	}
	data[61] = 0x0a
	data[62] = 0x21
	data[63] = 0x3c
	detection := DetectMemcpy(data)
	if detection == nil {
		t.Fatal("expected memcpy detection")
	}
	if detection.BitVal != detection.MaskVal {
		t.Fatalf("bitVal = %q", detection.BitVal)
	}
}

func TestDetectMemcpyNormalizesBaseFileSystemMkdirBit(t *testing.T) {
	data := make([]byte, 64)
	data[0] = 0x06
	copy(data[5:19], []byte{0x01, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x00, 0x05, 0x06, 0x00, 0x00, 0x00})
	for i := 5; i < 19; i++ {
		data[i] ^= 0x06
	}
	data[61] = 0x0a
	data[62] = 0x21
	data[63] = 0x3c

	detection := DetectMemcpy(data)
	if detection == nil {
		t.Fatal("expected memcpy detection")
	}
	if detection.MaskVal != "01180000000000ff000502000000" {
		t.Fatalf("maskVal = %q", detection.MaskVal)
	}
	if detection.BitVal != "01180000000000ff000502000000" {
		t.Fatalf("bitVal = %q", detection.BitVal)
	}
}

func TestDetectMemcpyNormalizesKnownEmulatorLoaderBits(t *testing.T) {
	data := make([]byte, 64)
	data[0] = 0xac
	copy(data[15:29], []byte{0x01, 0x18, 0x00, 0x00, 0x01, 0x00, 0x00, 0x2f, 0x00, 0x05, 0x02, 0x00, 0x10, 0x00})
	for i := 15; i < 29; i++ {
		data[i] ^= 0x0c
	}
	data[61] = 0x0a
	data[62] = 0x21
	data[63] = 0x3c

	detection := DetectMemcpy(data)
	if detection == nil {
		t.Fatal("expected memcpy detection")
	}
	if detection.MaskVal != "01180000000000ff000502000000" {
		t.Fatalf("maskVal = %q", detection.MaskVal)
	}
	if detection.BitVal != detection.MaskVal {
		t.Fatalf("bitVal = %q maskVal = %q", detection.BitVal, detection.MaskVal)
	}
}

func TestDetectMemcpyKeepsQSign9155LowLoaderBitUnnormalized(t *testing.T) {
	data := make([]byte, 64)
	data[0] = 0x99
	copy(data[14:28], []byte{0x01, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x05, 0x02, 0x00, 0x00, 0x00})
	for i := 14; i < 28; i++ {
		data[i] ^= 0x09
	}
	data[61] = 0x0a
	data[62] = 0x21
	data[63] = 0x3c

	detection := DetectMemcpy(data)
	if detection == nil {
		t.Fatal("expected memcpy detection")
	}
	if detection.MaskVal != "011d0000000000fe000502000000" {
		t.Fatalf("maskVal = %q", detection.MaskVal)
	}
}
