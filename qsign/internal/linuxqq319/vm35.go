package linuxqq319

const (
	vm35WordCount  = 32
	vm35StateWords = vm35WordCount + 4
	vm35BlockSize  = 16
)

func substituteWord(value uint32, table []byte) uint32 {
	// 查表顺序与 native 小端字节读取一致，不能替换成标准 AES S-box。
	return uint32(table[byte(value)]) |
		uint32(table[byte(value>>8)])<<8 |
		uint32(table[byte(value>>16)])<<16 |
		uint32(table[byte(value>>24)])<<24
}

func wideRotatePiece(value uint32, shift uint) uint64 {
	// VM 的移位在零扩展后的 64 位寄存器上完成，高 32 位会参与后续状态。
	wide := uint64(value)
	return wide<<shift | wide>>(32-shift)
}

func keyScheduleMix(value uint32) uint64 {
	return uint64(value) ^ wideRotatePiece(value, 13) ^ wideRotatePiece(value, 23)
}

func roundMix(value uint32) uint64 {
	result := uint64(value)
	for _, shift := range [...]uint{2, 10, 18, 24} {
		result ^= wideRotatePiece(value, shift)
	}
	return result
}

func signedDword(value uint32) uint64 {
	return uint64(int64(int32(value)))
}

func deriveInitialKey(seed []byte, tables vm35Tables) [4]uint64 {
	// B7 每四字节按 [b1,b0,b2,b3] 打包，再异或表尾常量并符号扩展。
	var initial [4]uint64
	for i := 0; i < 4; i++ {
		b0, b1, b2, b3 := seed[i*4], seed[i*4+1], seed[i*4+2], seed[i*4+3]
		packed := uint32(b1)<<24 | uint32(b0)<<16 | uint32(b2)<<8 | uint32(b3)
		initial[i] = signedDword(packed ^ tables.dwords[32+i])
	}
	return initial
}

func expandKey(initial [4]uint64, tables vm35Tables) [vm35StateWords]uint64 {
	// 主 VM 展开 4 个初始 qword，逐项生成 32 个 64 位轮密钥。
	var words [vm35StateWords]uint64
	copy(words[:4], initial[:])
	for i := 0; i < vm35WordCount; i++ {
		mixed := uint32(words[i+1] ^ words[i+2] ^ words[i+3] ^ uint64(tables.dwords[i]))
		substituted := substituteWord(mixed, tables.byteSubstitution)
		words[i+4] = words[i] ^ keyScheduleMix(substituted)
	}
	return words
}

func packStateWord(raw []byte) uint64 {
	b0, b1, b2, b3 := raw[0], raw[1], raw[2], raw[3]
	packed := uint32(b1)<<24 | uint32(b0)<<16 | uint32(b2)<<8 | uint32(b3)
	return signedDword(packed)
}

func prepareBlockState(block, chain []byte) [vm35StateWords]uint64 {
	// 每块先与 B8/前一块输出异或，再按 4、0、12、8 字节区间装入状态。
	var mixed [vm35BlockSize]byte
	for i := range mixed {
		mixed[i] = block[i] ^ chain[i]
	}
	var state [vm35StateWords]uint64
	state[0] = packStateWord(mixed[4:8])
	state[1] = packStateWord(mixed[0:4])
	state[2] = packStateWord(mixed[12:16])
	state[3] = packStateWord(mixed[8:12])
	return state
}

func transformState(initial [vm35StateWords]uint64, keys [vm35StateWords]uint64, tables vm35Tables) [vm35StateWords]uint64 {
	// 每轮用低 32 位查替换表，轮混合和状态更新仍保留 64 位结果。
	state := initial
	for i := 0; i < vm35WordCount; i++ {
		mixed := uint32(state[i+1] ^ state[i+2] ^ state[i+3] ^ keys[i+4])
		substituted := substituteWord(mixed, tables.byteSubstitution)
		state[i+4] = state[i] ^ roundMix(substituted) ^ signedDword(tables.dwords[31-i])
	}
	return state
}

func serializeBlock(state [vm35StateWords]uint64) [vm35BlockSize]byte {
	// native 只取末态的 34、35、32、33 号 word，并按 [2,3,1,0] 输出字节。
	var output [vm35BlockSize]byte
	for wordIndex, stateIndex := range [...]int{34, 35, 32, 33} {
		value := uint32(state[stateIndex])
		base := wordIndex * 4
		output[base] = byte(value >> 16)
		output[base+1] = byte(value >> 24)
		output[base+2] = byte(value >> 8)
		output[base+3] = byte(value)
	}
	return output
}

func transformVM35(input, keySeed, initialChain []byte, tables vm35Tables) []byte {
	// 入口固定接收 20 字节，补 12 个零后执行两个 16 字节链式块。
	var message [2 * vm35BlockSize]byte
	copy(message[:vm35InputBytes], input)
	initialKey := deriveInitialKey(keySeed, tables)
	keys := expandKey(initialKey, tables)
	chain := append([]byte(nil), initialChain...)
	output := make([]byte, 0, len(message))
	for offset := 0; offset < len(message); offset += vm35BlockSize {
		state := prepareBlockState(message[offset:offset+vm35BlockSize], chain)
		finalState := transformState(state, keys, tables)
		block := serializeBlock(finalState)
		output = append(output, block[:]...)
		chain = append(chain[:0], block[:]...)
	}
	return output
}
