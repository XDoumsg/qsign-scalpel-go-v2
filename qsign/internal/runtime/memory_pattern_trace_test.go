package runtime

import (
	"reflect"
	"testing"
)

func TestDecodeMemoryPattern(t *testing.T) {
	got, err := decodeMemoryPattern("0x01 35 00")
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x01, 0x35, 0x00}; !reflect.DeepEqual(got, want) {
		t.Fatalf("pattern = %x, want %x", got, want)
	}
	for _, input := range []string{"", "123", "zz"} {
		if _, err := decodeMemoryPattern(input); err == nil {
			t.Fatalf("decodeMemoryPattern(%q) succeeded", input)
		}
	}
}

func TestMemoryPatternWriteUsesGuestLittleEndian(t *testing.T) {
	data := memoryPatternWriteBytes(4, 0x003501)
	if got, want := data, []byte{0x01, 0x35, 0x00, 0x00}; !reflect.DeepEqual(got, want) {
		t.Fatalf("data = %x, want %x", got, want)
	}
	if got, want := memoryPatternOffsets(data, []byte{0x01, 0x35, 0x00}), []int{0}; !reflect.DeepEqual(got, want) {
		t.Fatalf("offsets = %v, want %v", got, want)
	}
}

func TestMemoryPatternOffsetsIncludesOverlappingMatches(t *testing.T) {
	got := memoryPatternOffsets([]byte{1, 1, 1}, []byte{1, 1})
	want := []int{0, 1}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("offsets = %v, want %v", got, want)
	}
}

func TestMemoryPatternRange(t *testing.T) {
	start, end, err := memoryPatternRange("0x406c0000:0x406d0000")
	if err != nil {
		t.Fatal(err)
	}
	if start != 0x406c0000 || end != 0x406d0000 {
		t.Fatalf("range = 0x%x:0x%x", start, end)
	}
	for _, input := range []string{"broken", "2:1", "x:2"} {
		if _, _, err := memoryPatternRange(input); err == nil {
			t.Fatalf("memoryPatternRange(%q) succeeded", input)
		}
	}
}

func TestMemoryPatternLiveEnabled(t *testing.T) {
	for _, input := range []string{"", "1", "true", "TRUE"} {
		if !memoryPatternLiveEnabled(input) {
			t.Fatalf("memoryPatternLiveEnabled(%q) = false", input)
		}
	}
	for _, input := range []string{"0", "false", "off"} {
		if memoryPatternLiveEnabled(input) {
			t.Fatalf("memoryPatternLiveEnabled(%q) = true", input)
		}
	}
}
