#include <jni.h>

JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_unicorn_Unicorn_enableBrCheckHook(
JNIEnv *env, jclass cls, jlong handle, jlong begin, jlong end);