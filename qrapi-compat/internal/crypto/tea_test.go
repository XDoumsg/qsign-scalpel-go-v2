package crypto

import (
	"bytes"
	"testing"
)

func TestQQTeaCipherRoundTrip(t *testing.T) {
	key := []byte("1234567890abcdef")
	cipher := NewQQTeaCipher(key)
	plain := []byte(`{"uin":10086,"cmd":"wtlogin.login"}`)

	encrypted := cipher.Encrypt(plain)
	decrypted, err := cipher.Decrypt(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted = %q, want %q", decrypted, plain)
	}
}

func TestEnvelopeCodecFields(t *testing.T) {
	encoded := EncodeEnvelope(&EncryptedEnvelope{
		PublicKey: []byte{0x01, 0x02},
		Cipher:    []byte{0x03, 0x04},
		Sign:      []byte{0x05},
	})
	decoded, err := DecodeEnvelope(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.PublicKey, []byte{0x01, 0x02}) || !bytes.Equal(decoded.Cipher, []byte{0x03, 0x04}) || !bytes.Equal(decoded.Sign, []byte{0x05}) {
		t.Fatalf("decoded = %+v", decoded)
	}
}
