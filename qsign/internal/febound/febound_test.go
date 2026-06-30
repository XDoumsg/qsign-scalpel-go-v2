package febound

import (
	"path/filepath"
	"testing"
)

func TestTransformMatchesKotlinFEBoundAlgorithm(t *testing.T) {
	transformer, err := Load(filepath.Join("..", "..", "..", "KQUnidbg", "qsign", "library", "9.1.16", "dtconfig.json"))
	if err != nil {
		t.Fatal(err)
	}
	input := []byte{0x00, 0x12, 0x34, 0xab, 0xff}
	encoded := transformer.Transform(typeEncode, input)
	if want := []byte{0xea, 0x24, 0xc8, 0xc1, 0xcf}; string(encoded) != string(want) {
		t.Fatalf("encoded = %x, want %x", encoded, want)
	}
	decoded := transformer.Transform(typeDecode, input)
	if want := []byte{0xbe, 0xac, 0x65, 0x96, 0xf2}; string(decoded) != string(want) {
		t.Fatalf("decoded = %x, want %x", decoded, want)
	}
}

func TestTransformUnsupportedModeReturnsZeroedOutput(t *testing.T) {
	transformer, err := Load(filepath.Join("..", "..", "..", "KQUnidbg", "qsign", "library", "9.1.16", "dtconfig.json"))
	if err != nil {
		t.Fatal(err)
	}
	got := transformer.Transform(99, []byte{0x12, 0x34})
	if len(got) != 2 || got[0] != 0 || got[1] != 0 {
		t.Fatalf("unsupported transform = %x, want zeroed output", got)
	}
}
