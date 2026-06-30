package tea

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef")
	plain := []byte("wtlogin.login payload")
	encrypted, err := EncryptWithRand(plain, key, bytes.NewReader(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if len(encrypted)%8 != 0 {
		t.Fatalf("encrypted length = %d", len(encrypted))
	}
	if bytes.Equal(encrypted, plain) {
		t.Fatal("encrypted data should differ from plain")
	}
	decrypted, err := Decrypt(encrypted, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted = %q", decrypted)
	}
}

func TestEncryptDecryptEmptyRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef")
	encrypted, err := EncryptWithRand(nil, key, bytes.NewReader(bytes.Repeat([]byte{0x23}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := Decrypt(encrypted, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(decrypted) != 0 {
		t.Fatalf("decrypted = %x", decrypted)
	}
}

func TestInvalidKey(t *testing.T) {
	if _, err := Encrypt([]byte("x"), []byte("short")); err == nil {
		t.Fatal("expected encrypt key error")
	}
	if _, err := Decrypt([]byte("1234567890123456"), []byte("short")); err == nil {
		t.Fatal("expected decrypt key error")
	}
}

func TestDecryptRejectsInvalidLength(t *testing.T) {
	_, err := Decrypt([]byte{1, 2, 3}, []byte("0123456789abcdef"))
	if err == nil {
		t.Fatal("expected invalid length error")
	}
}
