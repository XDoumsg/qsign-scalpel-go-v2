package linuxqq319

const (
	vm35WordCount  = 32 // 主变换的状态扩展字数
	vm35StateWords = vm35WordCount + 4
	vm35BlockSize  = 16 // 单块 16 字节；签名输入 20 字节补零后正好两块
)

// substituteWord 按 4 个字节分别查替换表，再按小端拼回 32 位。
// 查表时按"值的最低字节→最高字节"顺序取表项，这与 native 的字节读取顺序一致；
// 换成标准 AES S-box 或大端查表都会得到不同结果。
func substituteWord(value uint32, table []byte) uint32 {
	// 查表顺序与 native 小端字节读取一致，不能替换成标准 AES S-box。
	return uint32(table[byte(value)]) |
		uint32(table[byte(value>>8)])<<8 |
		uint32(table[byte(value>>16)])<<16 |
		uint32(table[byte(value>>24)])<<24
}

// wideRotatePiece 在零扩展后的 64 位寄存器上做旋转。
// VM 的移位宽度是按 64 位定义的：先放到 uint64，再左移 shift、右移 32-shift，
// 因此高 32 位会残留在结果里，后续异或会把它带进状态。
// 用 32 位旋转（bits.RotateLeft32）会丢掉这部分污染位，结果不匹配。
func wideRotatePiece(value uint32, shift uint) uint64 {
	// VM 的移位在零扩展后的 64 位寄存器上完成，高 32 位会参与后续状态。
	wide := uint64(value)
	return wide<<shift | wide>>(32-shift)
}

// keyScheduleMix 是密钥扩展用的异或链：item ^ rol13(item) ^ rol23(item)。
func keyScheduleMix(value uint32) uint64 {
	return uint64(value) ^ wideRotatePiece(value, 13) ^ wideRotatePiece(value, 23)
}

// roundMix 是主变换用的异或链：item ^ rol2 ^ rol10 ^ rol18 ^ rol24。
// 与 keyScheduleMix 的旋转量刻意不同，两者不可互换。
func roundMix(value uint32) uint64 {
	result := uint64(value)
	for _, shift := range [...]uint{2, 10, 18, 24} {
		result ^= wideRotatePiece(value, shift)
	}
	return result
}

// signedDword 把 32 位值按 int32 符号扩展到 64 位。
// native 在 64 位寄存器里做算术右移，负值会在高 32 位填 1；
// 用零扩展会让状态高位恒为 0，最终 sign 完全不同。
func signedDword(value uint32) uint64 {
	return uint64(int64(int32(value)))
}

// deriveInitialKey 从 16 字节种子派生 4 个 64 位初始密钥字。
// 每 4 字节按 [b1,b0,b2,b3] 打包（不是大端也不是小端），
// 再异或表尾常量并做符号扩展，这一步的字节序是 native 训练样本里最容易写错的地方。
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

// expandKey 复现 VM35 的密钥扩展：从 4 个初始字生成 36 个 64 位轮密钥。
// 递推式 words[i+4] = words[i] ^ keyScheduleMix(S(words[i+1]^words[i+2]^words[i+3]^K[i]))，
// 其中 S 是 256 字节替换表，K 是 dword 常量表。混入的是被截断到低 32 位的异或结果，
// 这是 native 在 64 位寄存器上取低半的行为，不能改成整 64 位异或。
func expandKey(initial [4]uint64, tables vm35Tables) [vm35StateWords]uint64 {
	// 主 VM 展开 4 个初始 qword，逐项生成 32 个 64 位轮密钥。
	var words [vm35StateWords]uint64
	copy(words[:4], initial[:])
	for i := 0; i < vm35WordCount; i++ {
		mixed := uint32(words[i+1] ^ words[i+2] ^ words[i+3] ^ uint64(tables.dwords[i]))
		substituted := substituteWord(mixed, tables.byteSubstitution)
		// 轮密钥只保存 64 位混合结果，低 32 位来自替换表，高位来自旋转污染。
		words[i+4] = words[i] ^ keyScheduleMix(substituted)
	}
	return words
}

// packStateWord 把 4 字节按 [b1,b0,b2,b3] 打包成 64 位有符号字。
// 与 deriveInitialKey 用同一套打包规则，保证状态与密钥在同一"字节座标系"下运算。
func packStateWord(raw []byte) uint64 {
	b0, b1, b2, b3 := raw[0], raw[1], raw[2], raw[3]
	packed := uint32(b1)<<24 | uint32(b0)<<16 | uint32(b2)<<8 | uint32(b3)
	return signedDword(packed)
}

// prepareBlockState 构造单块的初始状态：先与链值异或，再按
// 4:8、0:4、12:16、8:12 的乱序区间装入前 4 个状态字。
// 这个乱序是 native 的既有布局，按 0,4,8,12 顺序装会整体错位。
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

// transformState 是 VM35 的主变换：32 轮迭代，每轮把 1 个新字压入状态窗口。
// 每轮混入 dwords[31-i]（反向取轮常量），且只用低 32 位参与替换表查表，
// 状态更新本身保留 64 位——这两点共同决定了输出的高位形态。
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

// serializeBlock 只取末态的 34、35、32、33 号字输出 16 字节。
// 取字顺序与字节内顺序都不是自然序：word 下标 34,35,32,33，
// 字节偏移按 [2,3,1,0]（即 b2,b3,b1,b0）写出。这两个重排是 native 的输出约定。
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

// transformVM35 是签名链路的最后一段：分两块做 CBC 式链式分组变换。
// 输入固定 20 字节，补 12 个零后切成两个 16 字节块；
// 第 1 块以 vm35B8 为链值，第 2 块以上一块输出为链值。
// 两块输出拼起来就是 32 字节 sign。
func transformVM35(input, keySeed, initialChain []byte, tables vm35Tables) []byte {
	// 入口固定接收 20 字节，补 12 个零后执行两个 16 字节链式块。
	var message [2 * vm35BlockSize]byte
	copy(message[:vm35InputBytes], input)
	// 密钥扩展每块复用同一组轮密钥：只有链值随块变化。
	initialKey := deriveInitialKey(keySeed, tables)
	keys := expandKey(initialKey, tables)
	chain := append([]byte(nil), initialChain...)
	output := make([]byte, 0, len(message))
	for offset := 0; offset < len(message); offset += vm35BlockSize {
		state := prepareBlockState(message[offset:offset+vm35BlockSize], chain)
		finalState := transformState(state, keys, tables)
		block := serializeBlock(finalState)
		output = append(output, block[:]...)
		// 链值复用同一切片，避免每块都分配新内存。
		chain = append(chain[:0], block[:]...)
	}
	return output
}
