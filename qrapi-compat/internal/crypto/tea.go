package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

type QQTeaCipher struct {
	key []byte
}

func NewQQTeaCipher(key []byte) *QQTeaCipher {
	return &QQTeaCipher{key: append([]byte(nil), key...)}
}

func (c *QQTeaCipher) Encrypt(in []byte) []byte {
	if len(c.key) != 16 {
		panic("QQTeaCipher key length must be 16")
	}
	pos := (len(in) + 10) % 8
	if pos != 0 {
		pos = 8 - pos
	}
	plain := make([]byte, 8)
	prePlain := make([]byte, 8)
	out := make([]byte, len(in)+pos+10)
	randomBytes(plain)
	plain[0] = plain[0]&0xf8 | byte(pos)
	randomBytes(plain[1 : pos+1])
	cursor := pos + 1
	padding := 1
	crypt := 0
	preCrypt := 0
	header := true

	flush := func() {
		for i := 0; i < 8; i++ {
			if header {
				plain[i] ^= prePlain[i]
			} else {
				plain[i] ^= out[preCrypt+i]
			}
		}
		block := c.encipher(plain)
		copy(out[crypt:], block)
		for i := 0; i < 8; i++ {
			out[crypt+i] ^= prePlain[i]
		}
		copy(prePlain, plain)
		preCrypt = crypt
		crypt += 8
		cursor = 0
		header = false
	}

	for padding <= 2 {
		if cursor < 8 {
			plain[cursor] = randomByte()
			cursor++
			padding++
		}
		if cursor == 8 {
			flush()
		}
	}
	input := 0
	for input < len(in) {
		if cursor < 8 {
			plain[cursor] = in[input]
			cursor++
			input++
		}
		if cursor == 8 {
			flush()
		}
	}
	padding = 1
	for padding <= 7 {
		if cursor < 8 {
			plain[cursor] = 0
			cursor++
			padding++
		}
		if cursor == 8 {
			flush()
		}
	}
	return out
}

func (c *QQTeaCipher) Decrypt(in []byte) ([]byte, error) {
	if len(c.key) != 16 {
		return nil, fmt.Errorf("QQTeaCipher key length must be 16")
	}
	if len(in)%8 != 0 || len(in) < 16 {
		return nil, fmt.Errorf("invalid QQ TEA ciphertext length")
	}
	prePlain := c.decipher(in[:8])
	pos := int(prePlain[0] & 7)
	count := len(in) - pos - 10
	if count < 0 {
		return nil, fmt.Errorf("invalid QQ TEA padding")
	}
	out := make([]byte, count)
	m := make([]byte, 8)
	preCrypt := 0
	crypt := 8
	contextStart := 8
	cursor := pos + 1

	decrypt8 := func() bool {
		for cursor = 0; cursor < 8; cursor++ {
			if contextStart+cursor >= len(in) {
				return true
			}
			prePlain[cursor] ^= in[crypt+cursor]
		}
		prePlain = c.decipher(prePlain)
		contextStart += 8
		crypt += 8
		cursor = 0
		return true
	}

	padding := 1
	for padding <= 2 {
		if cursor < 8 {
			cursor++
			padding++
		}
		if cursor == 8 {
			m = in
			if !decrypt8() {
				return nil, fmt.Errorf("invalid QQ TEA block")
			}
		}
	}
	for i := 0; count != 0; {
		if cursor < 8 {
			out[i] = m[preCrypt+cursor] ^ prePlain[cursor]
			i++
			count--
			cursor++
		}
		if cursor == 8 {
			m = in
			preCrypt = crypt - 8
			if !decrypt8() {
				return nil, fmt.Errorf("invalid QQ TEA block")
			}
		}
	}
	padding = 1
	for padding < 8 {
		if cursor < 8 {
			if m[preCrypt+cursor]^prePlain[cursor] != 0 {
				return nil, fmt.Errorf("invalid QQ TEA zero padding")
			}
			cursor++
		}
		if cursor == 8 {
			m = in
			preCrypt = crypt
			if !decrypt8() {
				return nil, fmt.Errorf("invalid QQ TEA block")
			}
		}
		padding++
	}
	return out, nil
}

func (c *QQTeaCipher) encipher(in []byte) []byte {
	y := uint32(binary.BigEndian.Uint32(in[0:4]))
	z := uint32(binary.BigEndian.Uint32(in[4:8]))
	a := uint32(binary.BigEndian.Uint32(c.key[0:4]))
	b := uint32(binary.BigEndian.Uint32(c.key[4:8]))
	cc := uint32(binary.BigEndian.Uint32(c.key[8:12]))
	d := uint32(binary.BigEndian.Uint32(c.key[12:16]))
	sum := uint32(0)
	delta := uint32(0x9e3779b9)
	for i := 0; i < 16; i++ {
		sum += delta
		y += ((z << 4) + a) ^ (z + sum) ^ ((z >> 5) + b)
		z += ((y << 4) + cc) ^ (y + sum) ^ ((y >> 5) + d)
	}
	out := make([]byte, 8)
	binary.BigEndian.PutUint32(out[0:4], y)
	binary.BigEndian.PutUint32(out[4:8], z)
	return out
}

func (c *QQTeaCipher) decipher(in []byte) []byte {
	y := uint32(binary.BigEndian.Uint32(in[0:4]))
	z := uint32(binary.BigEndian.Uint32(in[4:8]))
	a := uint32(binary.BigEndian.Uint32(c.key[0:4]))
	b := uint32(binary.BigEndian.Uint32(c.key[4:8]))
	cc := uint32(binary.BigEndian.Uint32(c.key[8:12]))
	d := uint32(binary.BigEndian.Uint32(c.key[12:16]))
	delta := uint32(0x9e3779b9)
	sum := delta * 16
	for i := 0; i < 16; i++ {
		z -= ((y << 4) + cc) ^ (y + sum) ^ ((y >> 5) + d)
		y -= ((z << 4) + a) ^ (z + sum) ^ ((z >> 5) + b)
		sum -= delta
	}
	out := make([]byte, 8)
	binary.BigEndian.PutUint32(out[0:4], y)
	binary.BigEndian.PutUint32(out[4:8], z)
	return out
}

func randomBytes(out []byte) {
	if len(out) == 0 {
		return
	}
	if _, err := rand.Read(out); err != nil {
		panic(err)
	}
}

func randomByte() byte {
	var b [1]byte
	randomBytes(b[:])
	return b[0]
}
