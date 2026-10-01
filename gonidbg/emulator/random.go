package emulator

import (
	"fmt"
	"github.com/sisi0318/gonidbg/internal/randomsource"
	"io"
)

const atRandomSize = 16

func (e *Emulator) randomSource() io.Reader {
	if e.random == nil {
		e.random = randomsource.New(e.cfg.RandomSeed)
	}
	return e.random
}

func (e *Emulator) randomBytes(n int) ([]byte, error) {
	return readFrom(e.randomSource(), n)
}

func readFrom(source io.Reader, n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("negative random length %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(source, b); err != nil {
		return nil, fmt.Errorf("read random source: %w", err)
	}
	return b, nil
}
