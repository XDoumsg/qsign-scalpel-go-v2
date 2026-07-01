package crypto

import (
	"encoding/binary"
	"fmt"
	"io"
)

type EncryptedEnvelope struct {
	PublicKey []byte
	Cipher    []byte
	Sign      []byte
}

type EnvelopeCodec struct {
	Deriver *ECDHSharedKeyDeriver
}

func NewEnvelopeCodec() (*EnvelopeCodec, error) {
	deriver, err := NewECDHSharedKeyDeriver()
	if err != nil {
		return nil, err
	}
	return &EnvelopeCodec{Deriver: deriver}, nil
}

func (c *EnvelopeCodec) DecryptEnvelope(data []byte) ([]byte, *EncryptedEnvelope, error) {
	envelope, err := DecodeEnvelope(data)
	if err != nil {
		return nil, nil, err
	}
	if len(envelope.PublicKey) == 0 {
		return nil, nil, fmt.Errorf("envelope missing pub field")
	}
	key, err := c.Deriver.DeriveMD5Key(envelope.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	plain, err := NewQQTeaCipher(key).Decrypt(envelope.Cipher)
	if err != nil {
		return nil, nil, err
	}
	return plain, envelope, nil
}

func (c *EnvelopeCodec) EncryptForEnvelope(request *EncryptedEnvelope, plain []byte) ([]byte, error) {
	if request == nil || len(request.PublicKey) == 0 {
		return nil, fmt.Errorf("request envelope missing pub field")
	}
	key, err := c.Deriver.DeriveMD5Key(request.PublicKey)
	if err != nil {
		return nil, err
	}
	cipher := NewQQTeaCipher(key).Encrypt(plain)
	return EncodeEnvelope(&EncryptedEnvelope{Cipher: cipher}), nil
}

func DecodeEnvelope(data []byte) (*EncryptedEnvelope, error) {
	out := &EncryptedEnvelope{}
	for len(data) > 0 {
		key, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, io.ErrUnexpectedEOF
		}
		data = data[n:]
		field := int(key >> 3)
		wire := int(key & 7)
		if wire != 2 {
			return nil, fmt.Errorf("unsupported envelope wire type %d", wire)
		}
		size, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, io.ErrUnexpectedEOF
		}
		data = data[n:]
		if uint64(len(data)) < size {
			return nil, io.ErrUnexpectedEOF
		}
		value := append([]byte(nil), data[:size]...)
		data = data[size:]
		switch field {
		case 1:
			out.PublicKey = value
		case 2:
			out.Cipher = value
		case 3:
			out.Sign = value
		}
	}
	return out, nil
}

func EncodeEnvelope(envelope *EncryptedEnvelope) []byte {
	var out []byte
	out = appendBytesField(out, 1, envelope.PublicKey)
	out = appendBytesField(out, 2, envelope.Cipher)
	out = appendBytesField(out, 3, envelope.Sign)
	return out
}

func appendBytesField(out []byte, field int, value []byte) []byte {
	if len(value) == 0 {
		return out
	}
	out = binary.AppendUvarint(out, uint64(field<<3|2))
	out = binary.AppendUvarint(out, uint64(len(value)))
	out = append(out, value...)
	return out
}
