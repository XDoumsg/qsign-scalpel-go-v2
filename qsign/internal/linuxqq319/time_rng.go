package linuxqq319

import (
	"fmt"
	"math/bits"
)

const (
	nanosecondsPerSecond  = int64(1_000_000_000)
	microsecondsPerSecond = int64(1_000_000)
	glibcRandMax          = int64(0x7fffffff)
)

// glibcRand 复刻 glibc 的 TYPE_3 随机数发生器（7.20 起的 additive feedback）。
// 只实现 native 用到的部分：一次 srand 初始化 + 连续 next()。
// 状态不可导出，避免调用方误改后产生与 native 不一致的序列。
type glibcRand struct {
	state [31]uint32 // 31 个 32 位反馈状态字
	front int        // 读指针，初始化后从 3 开始
	rear  int        // 写指针，初始化后从 0 开始
}

// newGlibcRand 按 glibc TYPE_3 的初始化序列把 32 位种子铺成 31 个字。
// 关键点：中间变量按 int32 解释后再参与乘减，且用向零截断的除法；
// 用无符号运算或在负数上做向下取整都会和 native 分叉。
func newGlibcRand(seed uint32) *glibcRand {
	if seed == 0 {
		// glibc 把 0 种子替换成 1，否则状态会退化成全零序列。
		seed = 1
	}
	rng := &glibcRand{front: 3}
	word := int64(int32(seed))
	rng.state[0] = seed
	for i := 1; i < len(rng.state); i++ {
		// glibc 在高位 seed 下先按 int32 解释，再用向零截断除法生成状态。
		high := word / 127_773
		low := word - high*127_773
		word = 16_807*low - 2_836*high
		if word < 0 {
			word += glibcRandMax
		}
		stored := uint32(word)
		rng.state[i] = stored
		word = int64(int32(stored))
	}
	// 目标 libc 的 TYPE_3 状态先丢弃 310 个结果，后续 rand() 从该状态开始。
	// 这 310 次消耗是 glibc 的内部热身，漏掉会让首个输出错位。
	for i := 0; i < 310; i++ {
		rng.next()
	}
	return rng
}

// next 返回一个与 glibc rand() 等价的 31 位结果。
// 结果取 (state[front]+state[rear]) 的低 31 位，因此不能直接返回相加值。
func (r *glibcRand) next() uint32 {
	value := r.state[r.front] + r.state[r.rear]
	r.state[r.front] = value
	result := value >> 1
	r.front = (r.front + 1) % len(r.state)
	r.rear = (r.rear + 1) % len(r.state)
	return result
}

// clockMicroseconds 复现 native 的"system_clock → 秒内微秒"换算。
// 返回的是秒内余数而不是绝对微秒：epoch 之前的时间会得到负余数，
// 这与 C++ 有符号整除向零截断的行为一致，纯算侧不能做取模修正。
func clockMicroseconds(seconds, nanoseconds int64) (int64, error) {
	if nanoseconds < 0 || nanoseconds >= nanosecondsPerSecond {
		return 0, fmt.Errorf("nanoseconds must be in [0, 1000000000)")
	}

	// system_clock 使用有符号 int64 纳秒。单独处理两端秒值，避免乘法溢出。
	const maxInt64 = int64(^uint64(0) >> 1)
	const minInt64 = -maxInt64 - 1
	minWholeSeconds := minInt64 / nanosecondsPerSecond
	maxWholeSeconds := maxInt64 / nanosecondsPerSecond
	var epochNanoseconds int64
	switch {
	case seconds < minWholeSeconds-1 || seconds > maxWholeSeconds:
		return 0, fmt.Errorf("system_clock nanoseconds exceed int64")
	case seconds == minWholeSeconds-1:
		// MinInt64 位于前一秒的 145224192 纳秒处。
		const firstValidNanosecond = int64(145_224_192)
		if nanoseconds < firstValidNanosecond {
			return 0, fmt.Errorf("system_clock nanoseconds exceed int64")
		}
		epochNanoseconds = minInt64 + nanoseconds - firstValidNanosecond
	default:
		epochNanoseconds = seconds * nanosecondsPerSecond
		if epochNanoseconds > maxInt64-nanoseconds {
			return 0, fmt.Errorf("system_clock nanoseconds exceed int64")
		}
		epochNanoseconds += nanoseconds
	}

	// native 把 system_clock 转成微秒并取秒内余数。Go 与 C++ 的有符号
	// 整除都向零截断，所以 epoch 前的时间会保留负余数。
	epochMicroseconds := epochNanoseconds / 1_000
	wholeSeconds := epochMicroseconds / microsecondsPerSecond
	return epochMicroseconds - wholeSeconds*microsecondsPerSecond, nil
}

// glibcSeedFromMicroseconds 复现 native 传给 srand 的种子：
// 取秒内微秒的低 32 位，按大端解释成整数。字节序反了会得到另一条随机序列，
// 而这条序列直接决定 VM2 的 4 字节选择子。
func glibcSeedFromMicroseconds(microseconds int64) uint32 {
	return bits.ReverseBytes32(uint32(microseconds))
}

// deriveVM2 是签名链路的第一段（VM2）。
// 它把秒内微秒当随机种子，连续两次 rand() 取模映射到字母表，
// 再各自做 +0x48 / ^0x11 与 (x+0x26)^0x20 的派生，得到 4 字节输出。
// 后两字节由前两字节再变换而来，因此 VM2 实际只有 2 个自由度。
func deriveVM2(microseconds int64) []byte {
	// VM2 把秒内微秒的低 32 位按大端字节序用作 srand seed，再映射到捕获字母表。
	rng := newGlibcRand(glibcSeedFromMicroseconds(microseconds))
	var first [2]byte
	for i := range first {
		index := rng.next() % uint32(len(vm2Alphabet))
		first[i] = (vm2Alphabet[index] + 0x48) ^ 0x11
	}
	return []byte{
		first[0], first[1],
		(first[0] + 0x26) ^ 0x20,
		(first[1] + 0x26) ^ 0x20,
	}
}
