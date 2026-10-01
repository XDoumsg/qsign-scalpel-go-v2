// Package randomsource supplies one advancing random stream per emulator.
package randomsource

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"sync"
)

// New returns secure host entropy by default. A nonempty seed selects a stable
// AES-CTR stream for reproducible emulation, never for cryptographic secrets.
// Reads are serialized and byte consumption is independent of read boundaries.
func New(seed string) io.Reader {
	if seed == "" {
		return &source{reader: rand.Reader}
	}
	key := sha256.Sum256([]byte("gonidbg/random/v1\x00" + seed))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	} // SHA-256 always produces a valid AES-256 key.
	return &source{stream: cipher.NewCTR(block, make([]byte, aes.BlockSize))}
}

type source struct {
	mu     sync.Mutex
	reader io.Reader
	stream cipher.Stream
}

func (s *source) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reader != nil {
		return s.reader.Read(p)
	}
	clear(p)
	s.stream.XORKeyStream(p, p)
	return len(p), nil
}
