package linuxqq319

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

const (
	// Version 和 WrapperSHA256 把这组逆向常量绑定到唯一确认过的 Linux 包。
	Version        = "linux-qq-3.2.19-39038"
	WrapperSHA256  = "129a5f92575a3ca86e00e03359df48abb40357234f67813bf5cfb1113022068b"
	vm3Nonce       = uint64(0x14b7ba9329e934e3)
	vm35Trailer    = byte(0x04)
	vm35InputBytes = 20
)

var (
	vm2Alphabet = mustDecodeHex("222324282931323334353646485253546162636465663738393a3e4142434445456768696a6b2a6d6e72737475767778797a")
	vm35KeySeed = mustDecodeHex("053f06153f4400540604071d263f6d07")
	vm35B8      = mustDecodeHex("65043f011d071d011d0106303f052104")
	vm35SubHex  = "ddd1380d97057aac7fd51a4b0ea75a28143f29883c4c02b8c6359818f7ec6c43" +
		"54df23195b3d59f3af33c96271817909d1533e8f33265fec762a498172a71cef" +
		"3999cdad022fa9d788ee21c41aebd9c59aa4977eda7a176694a11d3d88ee21c4" +
		"8f0bdb689816d437e819b54a0d2d77395c58198de59857677f0564af63b6fef5" +
		"b73ca5ce902ca3b2734c549274365138a80a9e6e47df34356acfdc22c9c09b89" +
		"0caa82413aeab9e433265fec762a49813999cdad1aebd9c5f0deb30b72a71cef" +
		"d1533e8fad2485494f8f3b47876d46d63e69642acecb2ffcdab01755840714b5" +
		"aea2826301832ed9519b7ca62c1a1b6e5a51a340e96844e04d4369292eac1559"
	vm35DwordsHex = "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0" +
		"b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275" +
		"09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf" +
		"d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2" +
		"0123456789abcdeffedcba9876543210"
)

type vm35Tables struct {
	byteSubstitution []byte
	dwords           []uint32
}

func loadVM35Tables() (vm35Tables, error) {
	substitution, err := hex.DecodeString(vm35SubHex)
	if err != nil {
		return vm35Tables{}, fmt.Errorf("decode VM35 byte table: %w", err)
	}
	rawDwords, err := hex.DecodeString(vm35DwordsHex)
	if err != nil {
		return vm35Tables{}, fmt.Errorf("decode VM35 dword table: %w", err)
	}
	if len(substitution) != 256 || len(rawDwords) != 36*4 {
		return vm35Tables{}, fmt.Errorf("VM35 profile table length mismatch")
	}
	dwords := make([]uint32, 36)
	for i := range dwords {
		dwords[i] = binary.LittleEndian.Uint32(rawDwords[i*4 : i*4+4])
	}
	return vm35Tables{byteSubstitution: substitution, dwords: dwords}, nil
}

func mustDecodeHex(value string) []byte {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return decoded
}
