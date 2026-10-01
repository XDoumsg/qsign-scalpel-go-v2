package emulator

import (
	"encoding/binary"
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"unicode/utf16"
)

func le64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func (e *Emulator) decodeVaList(vaPtr uint64, n int) []uint64 {
	hdr, err := e.be.MemRead(vaPtr, 32)
	if err != nil {
		return make([]uint64, n)
	}
	grTop := le64(hdr[8:])
	stack := le64(hdr[0:])
	grOffs := int64(int32(binary.LittleEndian.Uint32(hdr[24:])))
	out := make([]uint64, n)
	stackPos := stack
	for i := 0; i < n; i++ {
		if grOffs < 0 {
			if v, err := e.be.MemRead(uint64(int64(grTop)+grOffs), 8); err == nil {
				out[i] = le64(v)
			}
			grOffs += 8
		} else {
			if v, err := e.be.MemRead(stackPos, 8); err == nil {
				out[i] = le64(v)
			}
			stackPos += 8
		}
	}
	return out
}

func jniLabel(idx int) string {
	if n := jniNames[idx]; n != "" {
		return n
	}
	return fmt.Sprintf("JNIEnv[%d]", idx)
}

func supportedJNISlots() []int {
	return []int{
		jniGetVersion,
		jniFindClass,
		10, // GetSuperclass
		11, // IsAssignableFrom
		13, // Throw
		14, // ThrowNew
		jniExceptionOccurred,
		jniExceptionDescribe,
		jniExceptionClear,
		19, // PushLocalFrame
		20, // PopLocalFrame
		jniNewGlobalRef,
		jniDeleteGlobalRef,
		jniDeleteLocalRef,
		jniIsSameObject,
		jniNewLocalRef,
		26, // EnsureLocalCapacity
		27, // AllocObject
		28, // NewObject
		29, // NewObjectV
		30, // NewObjectA
		jniGetObjectClass,
		32, // IsInstanceOf
		jniGetMethodID,
		34, // CallObjectMethod
		35, // CallObjectMethodV
		37, // CallBooleanMethod
		38, // CallBooleanMethodV
		49, // CallIntMethod
		50, // CallIntMethodV
		52, // CallLongMethod
		53, // CallLongMethodV
		61, // CallVoidMethod
		62, // CallVoidMethodV
		jniGetFieldID,
		95,  // GetObjectField
		100, // GetIntField
		104, // SetObjectField
		jniGetStaticMethodID,
		114, // CallStaticObjectMethod
		115, // CallStaticObjectMethodV
		129, // CallStaticIntMethod
		130, // CallStaticIntMethodV
		131, // CallStaticIntMethodA
		141, // CallStaticVoidMethod
		142, // CallStaticVoidMethodV
		143, // CallStaticVoidMethodA
		jniGetStaticFieldID,
		145, // GetStaticObjectField
		150, // GetStaticIntField
		164, // GetStringLength
		165, // GetStringChars
		166, // ReleaseStringChars
		jniNewStringUTF,
		jniGetStringUTFLength,
		jniGetStringUTFChars,
		jniReleaseStringUTFChrs,
		jniGetArrayLength,
		jniNewObjectArray,
		jniGetObjectArrayElement,
		jniSetObjectArrayElement,
		jniNewByteArray,
		jniGetByteArrayElements,
		jniRelByteArrayElements,
		jniGetByteArrayRegion,
		jniSetByteArrayRegion,
		jniRegisterNatives,
		217, // MonitorEnter
		218, // MonitorExit
		jniGetJavaVM,
		220, // GetStringRegion
		221, // GetStringUTFRegion
		jniNewWeakGlobalRef,
		jniDeleteWeakGlobalRef,
		jniExceptionCheck,
		jniGetObjectRefType,
	}
}

func (e *Emulator) jarg(b emu.Backend, n int) uint64 {
	regs := []emu.Reg{emu.RegX0, emu.RegX1, emu.RegX2, emu.RegX3, emu.RegX4, emu.RegX5, emu.RegX6, emu.RegX7}
	v, _ := b.RegRead(regs[n])
	return v
}
