package emulator

import "github.com/sisi0318/gonidbg/dvm"

// Each copied buffer owns a global reference, so deleting the caller's local
// handle cannot invalidate the pin. Release accepts any live alias of the array.
func (e *Emulator) getByteArrayElements(array, isCopy uint64) uint64 {
	ref := dvm.Ref(int32(array))
	obj := e.vm.Deref(ref)
	if obj == nil {
		e.throwArrayRegionException("java/lang/NullPointerException", "GetByteArrayElements requires an array")
		return 0
	}
	data, ok := obj.Value.([]byte)
	if !ok {
		e.throwArrayRegionException("java/lang/IllegalArgumentException", "GetByteArrayElements requires a byte array")
		return 0
	}
	if !e.validJNICopyOutput(isCopy) {
		return 0
	}
	// Keep an addressable buffer even for a zero-length array.
	size := (uint64(len(data)) + 16 + 0xfff) &^ uint64(0xfff)
	ptr, err := e.mem.MmapChecked(size, ProtRead|ProtWrite, "JNI byte array elements")
	if err != nil {
		e.throwArrayRegionException("java/lang/OutOfMemoryError", err.Error())
		return 0
	}
	if err := e.be.MemMap(ptr, size, ProtRead|ProtWrite); err != nil {
		e.mem.Munmap(ptr, size)
		e.throwArrayRegionException("java/lang/OutOfMemoryError", err.Error())
		return 0
	}
	rollback := func() {
		if e.be.MemUnmap(ptr, size) == nil {
			e.mem.Munmap(ptr, size)
		}
	}
	if len(data) != 0 {
		if err := e.be.MemWrite(ptr, data); err != nil {
			rollback()
			e.throwArrayRegionException("java/lang/RuntimeException", "GetByteArrayElements: "+err.Error())
			return 0
		}
	}
	if isCopy != 0 {
		if err := e.be.MemWrite(isCopy, []byte{1}); err != nil {
			rollback()
			e.throwArrayRegionException("java/lang/RuntimeException", "GetByteArrayElements isCopy: "+err.Error())
			return 0
		}
	}
	pin := e.vm.NewGlobalRef(ref)
	if pin == 0 {
		rollback()
		e.throwArrayRegionException("java/lang/OutOfMemoryError", "GetByteArrayElements: cannot retain array")
		return 0
	}
	if e.arrayPins == nil {
		e.arrayPins = make(map[uint64]dvm.Ref)
	}
	e.arrayPins[ptr] = pin
	return ptr
}

func (e *Emulator) releaseByteArrayElements(array, ptr, modeArg uint64) {
	// JNI jint occupies only the low 32 register bits on AArch64.
	mode := int32(modeArg)
	pin, found := e.arrayPins[ptr]
	// Invalid arguments are undefined by JNI. Our defensive policy is to leave
	// both the original pin and all arrays untouched, with no guest memory read.
	if !found || !e.vm.IsSameObject(pin, dvm.Ref(int32(array))) || (mode != 0 && mode != 1 && mode != 2) {
		return
	}
	obj := e.vm.Deref(pin)
	data, ok := obj.Value.([]byte)
	if !ok {
		return
	}
	if mode != 2 && len(data) != 0 { // JNI_ABORT discards changes without reading.
		if !e.jniReadableRange(ptr, uint64(len(data))) {
			e.throwArrayRegionException("java/lang/RuntimeException", "ReleaseByteArrayElements: buffer is not readable")
			return
		}
		input, err := e.be.MemRead(ptr, uint64(len(data)))
		if err != nil || len(input) != len(data) {
			e.throwArrayRegionException("java/lang/RuntimeException", "ReleaseByteArrayElements: incomplete memory read")
			return // Leave the pin available for retry or JNI_ABORT.
		}
		copy(data, input)
	}
	if mode == 1 { // JNI_COMMIT writes back but keeps the buffer and pin live.
		return
	}
	size := (uint64(len(data)) + 16 + 0xfff) &^ uint64(0xfff)
	if err := e.be.MemUnmap(ptr, size); err != nil {
		e.throwArrayRegionException("java/lang/RuntimeException", "ReleaseByteArrayElements: "+err.Error())
		return
	}
	e.mem.Munmap(ptr, size)
	delete(e.arrayPins, ptr)
	e.vm.DeleteGlobalRef(pin)
}
