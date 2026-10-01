package emulator

import (
	"github.com/sisi0318/gonidbg/dvm"
)

type methodRef struct {
	cls *dvm.Class
	m   *dvm.Method
}

type fieldRef struct {
	cls *dvm.Class
	f   *dvm.Field
}

const (
	jniGetVersion            = 4
	jniFindClass             = 6
	jniExceptionOccurred     = 15
	jniExceptionDescribe     = 16
	jniExceptionClear        = 17
	jniNewGlobalRef          = 21
	jniDeleteGlobalRef       = 22
	jniDeleteLocalRef        = 23
	jniIsSameObject          = 24
	jniNewLocalRef           = 25
	jniGetObjectClass        = 31
	jniGetMethodID           = 33
	jniGetFieldID            = 94
	jniGetStaticMethodID     = 113
	jniGetStaticFieldID      = 144
	jniNewStringUTF          = 167
	jniGetStringUTFLength    = 168
	jniGetStringUTFChars     = 169
	jniReleaseStringUTFChrs  = 170
	jniGetArrayLength        = 171
	jniNewObjectArray        = 172
	jniGetObjectArrayElement = 173
	jniSetObjectArrayElement = 174
	jniNewByteArray          = 176
	jniGetByteArrayElements  = 184
	jniRelByteArrayElements  = 192
	jniGetByteArrayRegion    = 200
	jniSetByteArrayRegion    = 208
	jniRegisterNatives       = 215
	jniGetJavaVM             = 219
	jniNewWeakGlobalRef      = 226
	jniDeleteWeakGlobalRef   = 227
	jniExceptionCheck        = 228
	jniGetObjectRefType      = 232
)

var jniNames = map[int]string{
	4: "GetVersion", 6: "FindClass", 10: "GetSuperclass", 11: "IsAssignableFrom",
	13: "Throw", 14: "ThrowNew",
	15: "ExceptionOccurred", 16: "ExceptionDescribe", 17: "ExceptionClear",
	19: "PushLocalFrame", 20: "PopLocalFrame", 21: "NewGlobalRef", 22: "DeleteGlobalRef",
	23: "DeleteLocalRef", 24: "IsSameObject", 25: "NewLocalRef", 26: "EnsureLocalCapacity",
	27: "AllocObject", 28: "NewObject", 29: "NewObjectV", 30: "NewObjectA",
	31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID",
	34: "CallObjectMethod", 35: "CallObjectMethodV", 37: "CallBooleanMethod", 38: "CallBooleanMethodV",
	49: "CallIntMethod", 50: "CallIntMethodV", 52: "CallLongMethod", 53: "CallLongMethodV",
	61: "CallVoidMethod", 62: "CallVoidMethodV",
	94: "GetFieldID", 113: "GetStaticMethodID", 114: "CallStaticObjectMethod",
	115: "CallStaticObjectMethodV", 144: "GetStaticFieldID", 164: "GetStringLength",
	165: "GetStringChars", 166: "ReleaseStringChars",
	167: "NewStringUTF", 168: "GetStringUTFLength", 169: "GetStringUTFChars",
	170: "ReleaseStringUTFChars", 171: "GetArrayLength",
	172: "NewObjectArray", 173: "GetObjectArrayElement", 174: "SetObjectArrayElement",
	176: "NewByteArray",
	184: "GetByteArrayElements", 192: "ReleaseByteArrayElements", 200: "GetByteArrayRegion",
	208: "SetByteArrayRegion", 215: "RegisterNatives", 217: "MonitorEnter", 218: "MonitorExit",
	219: "GetJavaVM", 220: "GetStringRegion", 221: "GetStringUTFRegion",
	226: "NewWeakGlobalRef", 227: "DeleteWeakGlobalRef",
	228: "ExceptionCheck", 232: "GetObjectRefType",
}
