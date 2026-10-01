package emulator

import "github.com/sisi0318/gonidbg/dvm"

type stringUTFPin struct {
	ref  dvm.Ref
	size uint64
}

func (e *Emulator) getStringUTFChars(array, isCopy uint64) uint64 {
	ref := dvm.Ref(int32(array))
	obj := e.vm.Deref(ref)
	if obj == nil {
		e.throwArrayRegionException("java/lang/NullPointerException", "GetStringUTFChars requires a string")
		return 0
	}
	s, ok := obj.Value.(string)
	if !ok {
		e.throwArrayRegionException("java/lang/IllegalArgumentException", "GetStringUTFChars requires a string")
		return 0
	}
	if !e.validJNICopyOutput(isCopy) {
		return 0
	}
	data := append(encodeModifiedUTF8(s), 0)
	size := (uint64(len(data)) + 4095) &^ uint64(4095)
	ptr, err := e.mem.MmapChecked(size, ProtRead|ProtWrite, "JNI UTF chars")
	if err != nil {
		e.throwArrayRegionException("java/lang/OutOfMemoryError", err.Error())
		return 0
	}
	if err = e.be.MemMap(ptr, size, ProtRead|ProtWrite); err != nil {
		e.mem.Munmap(ptr, size)
		e.throwArrayRegionException("java/lang/OutOfMemoryError", err.Error())
		return 0
	}
	rollback := func() {
		if e.be.MemUnmap(ptr, size) == nil {
			e.mem.Munmap(ptr, size)
		}
	}
	if err = e.be.MemWrite(ptr, data); err == nil && isCopy != 0 {
		err = e.be.MemWrite(isCopy, []byte{1})
	}
	if err != nil {
		rollback()
		e.throwArrayRegionException("java/lang/RuntimeException", err.Error())
		return 0
	}
	pin := e.vm.NewGlobalRef(ref)
	if pin == 0 {
		rollback()
		e.throwArrayRegionException("java/lang/OutOfMemoryError", "retain UTF string")
		return 0
	}
	if e.stringUTFPins == nil {
		e.stringUTFPins = make(map[uint64]stringUTFPin)
	}
	e.stringUTFPins[ptr] = stringUTFPin{pin, size}
	return ptr
}

func (e *Emulator) releaseStringUTFChars(array, ptr uint64) {
	pin, ok := e.stringUTFPins[ptr]
	if !ok || !e.vm.IsSameObject(pin.ref, dvm.Ref(int32(array))) {
		return
	}
	if err := e.be.MemUnmap(ptr, pin.size); err != nil {
		e.throwArrayRegionException("java/lang/RuntimeException", err.Error())
		return
	}
	e.mem.Munmap(ptr, pin.size)
	delete(e.stringUTFPins, ptr)
	e.vm.DeleteGlobalRef(pin.ref)
}
