package linuxqq319

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

const (
	// Version 和 WrapperSHA256 把这组逆向常量绑定到唯一确认过的 Linux 包。
	// 换包必须重新采样样本并重做链路，否则样本比对会整体失败。
	Version       = "linux-qq-3.2.19-39038"
	WrapperSHA256 = "129a5f92575a3ca86e00e03359df48abb40357234f67813bf5cfb1113022068b"
	// vm3Nonce 是 native 里写死的 ChaCha20 nonce（8 字节，进 state 的 14/15 号 word）。
	// 它不随请求变化，因此同一份 payload 在同一微秒内必然得到同一个 VM3 结果。
	vm3Nonce = uint64(0x14b7ba9329e934e3)
	// vm35Trailer 是拼进 VM35 输入第 20 字节的固定尾标记。
	vm35Trailer = byte(0x04)
	// vm35InputBytes 是 VM35 的输入长度：selector7[2:]（19 字节）+ 尾标记。
	// 这个长度决定"补 12 个零、切两个 16 字节块"的分块方式，不能改。
	vm35InputBytes = 20
)

var (
	// vm2Alphabet 是 VM2 的字符映射表，十六进制编码是因为原始采集里
	// 存在非可打印字节；表内顺序即 native 取模后的下标含义，不可排序或去重。
	vm2Alphabet = mustDecodeHex("222324282931323334353646485253546162636465663738393a3e4142434445456768696a6b2a6d6e72737475767778797a")
	// vm35KeySeed 是 VM35 派生初始密钥的 16 字节种子（4 个 dword 的输入）。
	// 它来自 native 常量区，按 [b1,b0,b2,b3] 顺序打包后再异或表尾常量。
	vm35KeySeed = mustDecodeHex("053f06153f4400540604071d263f6d07")
	// vm35B8 既是第一块的链值，也是第二块要异或的前一块输出（B8 段常量）。
	vm35B8 = mustDecodeHex("65043f011d071d011d0106303f052104")
	// vm35SubHex 是 256 字节字节替换表。它不是标准 AES S-box：
	// 虽然形状相同，但取值被 native 重排过，直接套 AES 会得到错误结果。
	vm35SubHex = "ddd1380d97057aac7fd51a4b0ea75a28143f29883c4c02b8c6359818f7ec6c43" +
		"54df23195b3d59f3af33c96271817909d1533e8f33265fec762a498172a71cef" +
		"3999cdad022fa9d788ee21c41aebd9c59aa4977eda7a176694a11d3d88ee21c4" +
		"8f0bdb689816d437e819b54a0d2d77395c58198de59857677f0564af63b6fef5" +
		"b73ca5ce902ca3b2734c549274365138a80a9e6e47df34356acfdc22c9c09b89" +
		"0caa82413aeab9e433265fec762a49813999cdad1aebd9c5f0deb30b72a71cef" +
		"d1533e8fad2485494f8f3b47876d46d63e69642acecb2ffcdab01755840714b5" +
		"aea2826301832ed9519b7ca62c1a1b6e5a51a340e96844e04d4369292eac1559"
	// vm35DwordsHex 是 36 个小端 dword 常量：前 32 个参与密钥扩展的轮常量，
	// 第 32~35 个用于初始密钥异或，末尾还带 4 个轮常量（序号 31-i 反向取用）。
	// 顺序与 native 静态表一致，按小端解析，不能当成大端读。
	vm35DwordsHex = "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0" +
		"b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275" +
		"09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf" +
		"d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2" +
		"0123456789abcdeffedcba9876543210"
)

// vm35Tables 是 VM35 需要的两张静态表，构造 Signer 时解析一次后只读共享。
type vm35Tables struct {
	byteSubstitution []byte   // 256 字节替换表
	dwords           []uint32 // 36 个轮常量／初始密钥异或常量
}

// loadVM35Tables 解码并校验常量表长度。
// 长度检查是防呆：常量一旦被改错，后续变换会静默产出错误 sign，
// 与其等到样本比对失败，不如在构造阶段直接报错。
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
