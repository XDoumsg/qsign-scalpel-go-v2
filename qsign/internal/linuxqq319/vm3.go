package linuxqq319

import (
	"crypto/md5"
	"encoding/binary"
)

// deriveVM3Seed 把 VM2 的 4 字节输出重排成 VM3 的 8 字节种子。
// 4 个固定字节（0x61 0x24 0x28 0x65）来自 native 常量，
// 剩下 4 个字节由 vm2 逐字节异或得到；下标顺序 [2,3,_,_,_,_,0,1] 是 native 的
// 实际重排顺序，务必保持，不能按自然顺序写。
func deriveVM3Seed(vm2 []byte) [8]byte {
	// 该 8 字节种子由 VM2 的四字节输出、固定常量和 native 重排顺序组成。
	var seed [8]byte
	seed[0] = vm2[2] ^ 0x39
	seed[1] = vm2[3] ^ 0x21
	seed[2] = 0x61
	seed[3] = 0x24
	seed[4] = 0x28
	seed[5] = 0x65
	seed[6] = vm2[0] ^ 0x26
	seed[7] = vm2[1] ^ 0x4f
	return seed
}

// deriveVM3Input 用 8 字节种子跑一遍 RC4（KSA + PRGA），产出 8 字节密钥前缀。
// native 只取前 8 个 PRGA 字节，因此这里也只迭代 8 次；
// 多算或少算都会让 ChaCha20 的 key 前缀整体错位。
func deriveVM3Input(seed [8]byte) [8]byte {
	// native 先以这 8 字节跑 RC4 KSA，再取前 8 个 PRGA 字节与种子异或。
	var state [256]byte
	for i := range state {
		state[i] = byte(i)
	}
	var j byte
	for i := range state {
		// 种子按 i&7 循环取用：8 字节种子平均铺满 256 字节 S 盒。
		j += state[i] + seed[i&7]
		state[i], state[j] = state[j], state[i]
	}

	output := seed
	var i byte
	j = 0
	for offset := range output {
		i++
		j += state[i]
		state[i], state[j] = state[j], state[i]
		// 这里用 uint16 相加再取低 8 位，等价于 C 的 unsigned char 溢出回绕。
		output[offset] ^= state[byte(uint16(state[i])+uint16(state[j]))]
	}
	return output
}

// deriveVM3 是签名链路的第二段（VM3）：用 RC4 派生的 8 字节做 ChaCha20 key 前缀，
// 对一个 20 字节消息流做异或，输出 20 字节结果。
func deriveVM3(payload []byte, microseconds int64, vm2 []byte) []byte {
	// VM3 的 ChaCha20 key 只有前 8 字节来自 RC4；余下 24 字节为零。
	// 这是 native 的既有构造，不能"补全"成完整随机 key。
	vm2Seed := deriveVM3Seed(vm2)
	vm3KeyPrefix := deriveVM3Input(vm2Seed)
	var key [32]byte
	copy(key[:8], vm3KeyPrefix[:])
	stream := chacha20Block(key, vm3Nonce)

	// 输入为 MD5(payload) || 秒内微秒低 32 位（大端），输出再与流和 0x81 异或。
	// 注意消息里放的是 payload 的摘要而不是 payload 本身，因此 VM3 对
	// 超长 buffer 也只需要固定 20 字节的处理量。
	message := make([]byte, 20)
	digest := md5.Sum(payload)
	copy(message[:16], digest[:])
	binary.BigEndian.PutUint32(message[16:], uint32(microseconds))
	for i := range message {
		message[i] ^= stream[i] ^ 0x81
	}
	return message
}

// chacha20Block 复现 native 的 ChaCha20 分组函数（只算一个 64 字节块，
// 没有计数器递增逻辑，因为 native 也只用第一块）。
// state 布局是标准 ChaCha：4 个常量 word + 8 个 key word + 2 个 nonce word，
// 没有 counter 字段——nonce 直接占据 12/13 号位置之后的 14/15 号 word。
func chacha20Block(key [32]byte, nonce uint64) [64]byte {
	// 复现 native 的 20 轮 ChaCha block：8 字节 nonce 放入 state 最后两个 word。
	initial := [16]uint32{
		0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
	}
	for i := 0; i < 8; i++ {
		initial[4+i] = binary.LittleEndian.Uint32(key[i*4 : i*4+4])
	}
	initial[14] = uint32(nonce)
	initial[15] = uint32(nonce >> 32)
	state := initial
	// 20 轮 = 10 次"列 + 对角"双轮，与标准 ChaCha20 一致。
	for round := 0; round < 10; round++ {
		quarterRound(&state, 0, 4, 8, 12)
		quarterRound(&state, 1, 5, 9, 13)
		quarterRound(&state, 2, 6, 10, 14)
		quarterRound(&state, 3, 7, 11, 15)
		quarterRound(&state, 0, 5, 10, 15)
		quarterRound(&state, 1, 6, 11, 12)
		quarterRound(&state, 2, 7, 8, 13)
		quarterRound(&state, 3, 4, 9, 14)
	}
	// 输出前把初始 state 加回去（ChaCha 的 feed-forward），再按小端序列化。
	var output [64]byte
	for i, word := range state {
		binary.LittleEndian.PutUint32(output[i*4:], word+initial[i])
	}
	return output
}

// quarterRound 是 ChaCha20 的四分之一轮：加、异或、循环左移三步组合。
// 移位顺序 16/12/8/7 是算法定义，不能换成别的旋转量。
func quarterRound(state *[16]uint32, a, b, c, d int) {
	state[a] += state[b]
	state[d] = rotateLeft(state[d]^state[a], 16)
	state[c] += state[d]
	state[b] = rotateLeft(state[b]^state[c], 12)
	state[a] += state[b]
	state[d] = rotateLeft(state[d]^state[a], 8)
	state[c] += state[d]
	state[b] = rotateLeft(state[b]^state[c], 7)
}

// rotateLeft 是 32 位循环左移，作为 Go 1.21 之前 bits.RotateLeft32 的等价实现。
func rotateLeft(value uint32, count uint) uint32 {
	return value<<count | value>>(32-count)
}
