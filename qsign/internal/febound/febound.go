package febound

import (
	"encoding/json"
	"fmt"
	"os"
)

const (
	level1     = 32
	level2     = 16
	typeEncode = 1
	typeDecode = 2
)

type Transformer struct {
	encode [level1][level2]byte
	decode [level1][level2]byte
}

type configFile struct {
	Encode [][]int `json:"en"`
	Decode [][]int `json:"de"`
}

func Load(path string) (*Transformer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read febound config: %w", err)
	}
	var cfg configFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse febound config: %w", err)
	}
	t := &Transformer{}
	fillTable(&t.encode, cfg.Encode)
	fillTable(&t.decode, cfg.Decode)
	return t, nil
}

func fillTable(dst *[level1][level2]byte, src [][]int) {
	for i := 0; i < len(src) && i < level1; i++ {
		for j := 0; j < len(src[i]) && j < level2; j++ {
			dst[i][j] = byte(src[i][j])
		}
	}
}

func (t *Transformer) Transform(mode int32, data []byte) []byte {
	out := make([]byte, len(data))
	if t == nil {
		return out
	}
	switch mode {
	case typeEncode:
		transformInner(data, out, t.encode)
	case typeDecode:
		transformInner(data, out, t.decode)
	}
	return out
}

func transformInner(in []byte, out []byte, table [level1][level2]byte) {
	for i, value := range in {
		i2 := i * typeDecode
		low := table[(i2+typeEncode)%level1][value&0x0f]
		high := table[i2%level1][(value>>4)&0x0f] << 4
		out[i] = high | low
	}
}
