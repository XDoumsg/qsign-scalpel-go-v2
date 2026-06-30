package tea

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	mask32 = uint32(0xffffffff)
	delta  = uint32(0x9e3779b9)
	sum16  = uint32(0xe3779b90)
)

func Encrypt(data, key []byte) ([]byte, error) {
	return EncryptWithRand(data, key, rand.Reader)
}

func EncryptWithRand(data, key []byte, random io.Reader) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("tea key length = %d, want 16", len(key))
	}
	if random == nil {
		random = rand.Reader
	}
	t := &cipher{key: key, plain: make([]byte, 8), prePlain: make([]byte, 8), header: true, random: random}
	pos := (len(data) + 10) % 8
	if pos != 0 {
		pos = 8 - pos
	}
	t.pos = pos
	t.out = make([]byte, pos+len(data)+10)

	first, err := t.randByte()
	if err != nil {
		return nil, err
	}
	t.plain[0] = (first & 0xf8) | byte(pos)
	for i := 1; i <= pos; i++ {
		t.plain[i], err = t.randByte()
		if err != nil {
			return nil, err
		}
	}
	t.pos = pos + 1

	t.padding = 1
	for t.padding <= 2 {
		if t.pos < 8 {
			t.plain[t.pos], err = t.randByte()
			if err != nil {
				return nil, err
			}
			t.pos++
			t.padding++
		}
		if t.pos == 8 {
			t.encrypt8Bytes()
		}
	}

	for offset := 0; offset < len(data); {
		if t.pos < 8 {
			t.plain[t.pos] = data[offset]
			t.pos++
			offset++
		}
		if t.pos == 8 {
			t.encrypt8Bytes()
		}
	}

	t.padding = 1
	for t.padding <= 7 {
		if t.pos < 8 {
			t.plain[t.pos] = 0
			t.pos++
			t.padding++
		}
		if t.pos == 8 {
			t.encrypt8Bytes()
		}
	}
	out := make([]byte, len(t.out))
	copy(out, t.out)
	return out, nil
}

func Decrypt(data, key []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("tea key length = %d, want 16", len(key))
	}
	if len(data)%8 != 0 || len(data) < 16 {
		return nil, fmt.Errorf("invalid encrypted length: %d", len(data))
	}
	t := &cipher{key: key, preCrypt: 0, crypt: 0}
	prePlain := t.decipher(data, 0)
	t.prePlain = prePlain
	t.pos = int(prePlain[0] & 7)
	outLen := len(data) - t.pos - 10
	if outLen < 0 {
		return nil, fmt.Errorf("invalid plain length: %d", outLen)
	}
	out := make([]byte, outLen)
	t.out = out
	t.preCrypt = 0
	t.crypt = 8
	t.contextStart = 8
	src := make([]byte, 8)

	t.pos++
	for t.padding = 1; t.padding <= 2; {
		if t.pos < 8 {
			t.pos++
			t.padding++
		}
		if t.pos == 8 {
			if !t.decrypt8Bytes(data, 0, len(data)) {
				return nil, fmt.Errorf("decrypt failed")
			}
			src = data
		}
	}

	for outOffset := 0; outLen != 0; {
		if t.pos < 8 {
			out[outOffset] = src[t.preCrypt+t.pos] ^ t.prePlain[t.pos]
			outOffset++
			outLen--
			t.pos++
		}
		if t.pos == 8 {
			t.preCrypt = t.crypt - 8
			if !t.decrypt8Bytes(data, 0, len(data)) {
				return nil, fmt.Errorf("decrypt failed")
			}
			src = data
		}
	}

	for t.padding = 1; t.padding < 8; {
		if t.pos < 8 {
			if src[t.preCrypt+t.pos]^t.prePlain[t.pos] != 0 {
				return nil, fmt.Errorf("invalid zero padding")
			}
			t.pos++
		}
		if t.pos == 8 {
			t.preCrypt = t.crypt
			if !t.decrypt8Bytes(data, 0, len(data)) {
				return nil, fmt.Errorf("decrypt failed")
			}
			src = data
		}
		t.padding++
	}
	return out, nil
}

type cipher struct {
	key          []byte
	out          []byte
	plain        []byte
	prePlain     []byte
	pos          int
	padding      int
	crypt        int
	preCrypt     int
	header       bool
	random       io.Reader
	contextStart int
}

func (c *cipher) encrypt8Bytes() {
	for i := 0; i < 8; i++ {
		if c.header {
			c.plain[i] ^= c.prePlain[i]
		} else {
			c.plain[i] ^= c.out[c.preCrypt+i]
		}
	}
	enc := c.encipher(c.plain)
	copy(c.out[c.crypt:], enc)
	for i := 0; i < 8; i++ {
		c.out[c.crypt+i] ^= c.prePlain[i]
	}
	copy(c.prePlain, c.plain)
	c.preCrypt = c.crypt
	c.crypt += 8
	c.pos = 0
	c.header = false
}

func (c *cipher) decrypt8Bytes(data []byte, offset int, length int) bool {
	c.pos = 0
	for c.pos < 8 {
		if c.contextStart+c.pos >= length {
			return true
		}
		c.prePlain[c.pos] ^= data[c.crypt+offset+c.pos]
		c.pos++
	}
	c.prePlain = c.decipher(c.prePlain, 0)
	c.contextStart += 8
	c.crypt += 8
	c.pos = 0
	return true
}

func (c *cipher) encipher(block []byte) []byte {
	y := binary.BigEndian.Uint32(block[0:4])
	z := binary.BigEndian.Uint32(block[4:8])
	a := binary.BigEndian.Uint32(c.key[0:4])
	b := binary.BigEndian.Uint32(c.key[4:8])
	cc := binary.BigEndian.Uint32(c.key[8:12])
	d := binary.BigEndian.Uint32(c.key[12:16])
	sum := uint32(0)
	for i := 0; i < 16; i++ {
		sum = (sum + delta) & mask32
		y = (y + ((((z << 4) + a) ^ (z + sum)) ^ ((z >> 5) + b))) & mask32
		z = (z + ((((y << 4) + cc) ^ (y + sum)) ^ ((y >> 5) + d))) & mask32
	}
	out := make([]byte, 8)
	binary.BigEndian.PutUint32(out[0:4], y)
	binary.BigEndian.PutUint32(out[4:8], z)
	return out
}

func (c *cipher) decipher(block []byte, offset int) []byte {
	y := binary.BigEndian.Uint32(block[offset : offset+4])
	z := binary.BigEndian.Uint32(block[offset+4 : offset+8])
	a := binary.BigEndian.Uint32(c.key[0:4])
	b := binary.BigEndian.Uint32(c.key[4:8])
	cc := binary.BigEndian.Uint32(c.key[8:12])
	d := binary.BigEndian.Uint32(c.key[12:16])
	sum := sum16
	for i := 0; i < 16; i++ {
		z = (z - ((((y << 4) + cc) ^ (y + sum)) ^ ((y >> 5) + d))) & mask32
		y = (y - ((((z << 4) + a) ^ (z + sum)) ^ ((z >> 5) + b))) & mask32
		sum = (sum - delta) & mask32
	}
	out := make([]byte, 8)
	binary.BigEndian.PutUint32(out[0:4], y)
	binary.BigEndian.PutUint32(out[4:8], z)
	return out
}

func (c *cipher) randByte() (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(c.random, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}
