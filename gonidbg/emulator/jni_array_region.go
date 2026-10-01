package emulator

import (
	"fmt"

	"github.com/sisi0318/gonidbg/dvm"
)

func (e *Emulator) throwArrayRegionException(class, message string) {
	ref := e.vm.NewObject(e.vm.ResolveClass(class), message)
	e.vm.ThrowException(e.vm.Deref(ref))
}

func (e *Emulator) byteArrayRegion(array, startArg, lengthArg uint64) ([]byte, bool) {
	obj := e.vm.Deref(dvm.Ref(int32(array)))
	if obj == nil {
		e.throwArrayRegionException("java/lang/NullPointerException", "byte array region requires an array")
		return nil, false
	}
	data, ok := obj.Value.([]byte)
	if !ok {
		e.throwArrayRegionException("java/lang/IllegalArgumentException", "byte array region requires a byte array")
		return nil, false
	}
	// JNI jsize is signed 32-bit even on AArch64. Widen before addition so
	// neither signed nor register-width overflow can bypass the bounds check.
	start, length := int32(startArg), int32(lengthArg)
	end := int64(start) + int64(length)
	if start < 0 || length < 0 || end > int64(len(data)) {
		e.throwArrayRegionException("java/lang/ArrayIndexOutOfBoundsException",
			fmt.Sprintf("byte array region start=%d length=%d exceeds %d bytes", start, length, len(data)))
		return nil, false
	}
	return data[int(start):int(end)], true
}

func (e *Emulator) getByteArrayRegion(array, start, length, buf uint64) {
	data, ok := e.byteArrayRegion(array, start, length)
	if !ok || len(data) == 0 {
		return
	}
	if err := e.be.MemWrite(buf, data); err != nil {
		e.throwArrayRegionException("java/lang/RuntimeException", "GetByteArrayRegion: "+err.Error())
	}
}

func (e *Emulator) setByteArrayRegion(array, start, length, buf uint64) {
	data, ok := e.byteArrayRegion(array, start, length)
	if !ok || len(data) == 0 {
		return
	}
	input, err := e.be.MemRead(buf, uint64(len(data)))
	if err != nil {
		e.throwArrayRegionException("java/lang/RuntimeException", "SetByteArrayRegion: "+err.Error())
		return
	}
	if len(input) != len(data) {
		e.throwArrayRegionException("java/lang/RuntimeException", "SetByteArrayRegion: short memory read")
		return
	}
	copy(data, input)
}
