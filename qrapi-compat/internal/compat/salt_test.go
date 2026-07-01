package compat

import (
	"encoding/hex"
	"testing"
)

func TestEnergySaltV1MatchesKotlinLayout(t *testing.T) {
	salt, err := EnergySalt("10086", "00112233445566778899aabbccddeeff", "9.1.55", "12", "")
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(salt)
	want := "0000000000002766001000112233445566778899aabbccddeeff000a392e312e35350000000c00000000"
	if got != want {
		t.Fatalf("salt = %s, want %s", got, want)
	}
}

func TestEnergySaltV2MatchesKotlinLayout(t *testing.T) {
	salt, err := EnergySalt("10086", "00112233445566778899aabbccddeeff", "9.1.55", "12", "v2")
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(salt)
	want := "00000000001000112233445566778899aabbccddeeff000a392e312e35350000000c0000000000000000"
	if got != want {
		t.Fatalf("salt = %s, want %s", got, want)
	}
}
