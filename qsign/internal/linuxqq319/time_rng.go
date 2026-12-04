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

type glibcRand struct {
	state [31]uint32
	front int
	rear  int
}

func newGlibcRand(seed uint32) *glibcRand {
	if seed == 0 {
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
	for i := 0; i < 310; i++ {
		rng.next()
	}
	return rng
}

func (r *glibcRand) next() uint32 {
	value := r.state[r.front] + r.state[r.rear]
	r.state[r.front] = value
	result := value >> 1
	r.front = (r.front + 1) % len(r.state)
	r.rear = (r.rear + 1) % len(r.state)
	return result
}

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

func glibcSeedFromMicroseconds(microseconds int64) uint32 {
	return bits.ReverseBytes32(uint32(microseconds))
}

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
