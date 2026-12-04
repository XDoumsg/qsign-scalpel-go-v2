package linuxqq319

import (
	"crypto/md5"
	"encoding/binary"
)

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

func deriveVM3Input(seed [8]byte) [8]byte {
	// native 先以这 8 字节跑 RC4 KSA，再取前 8 个 PRGA 字节与种子异或。
	var state [256]byte
	for i := range state {
		state[i] = byte(i)
	}
	var j byte
	for i := range state {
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
		output[offset] ^= state[byte(uint16(state[i])+uint16(state[j]))]
	}
	return output
}

func deriveVM3(payload []byte, microseconds int64, vm2 []byte) []byte {
	// VM3 的 ChaCha20 key 只有前 8 字节来自 RC4；余下 24 字节为零。
	vm2Seed := deriveVM3Seed(vm2)
	vm3KeyPrefix := deriveVM3Input(vm2Seed)
	var key [32]byte
	copy(key[:8], vm3KeyPrefix[:])
	stream := chacha20Block(key, vm3Nonce)

	// 输入为 MD5(payload) || 秒内微秒低 32 位（大端），输出再与流和 0x81 异或。
	message := make([]byte, 20)
	digest := md5.Sum(payload)
	copy(message[:16], digest[:])
	binary.BigEndian.PutUint32(message[16:], uint32(microseconds))
	for i := range message {
		message[i] ^= stream[i] ^ 0x81
	}
	return message
}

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
	var output [64]byte
	for i, word := range state {
		binary.LittleEndian.PutUint32(output[i*4:], word+initial[i])
	}
	return output
}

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

func rotateLeft(value uint32, count uint) uint32 {
	return value<<count | value>>(32-count)
}
