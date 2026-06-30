/*
#include <stdio.h>
#include <inttypes.h>
#include <unicorn/unicorn.h>
#include <jni.h>
#include "unicorn.h"

// 调试模式开关
//#define BR_CHECK_DEBUG 1

typedef struct BrHookContext {
    uc_engine *uc;
    uc_hook code_hh; // CODE钩子句柄
    uc_hook mem_hh; // MEM钩子句柄
    uint64_t begin;
    uint64_t end;
    uc_arch arch;
    uint64_t recent_addresses[50]; // 存储最近5个地址
    int index; // 当前写入位置
    int count; // 当前存储的数量（最多5）
} BrHookContext;

/* ==================== CODE钩子回调 ==================== #1#
static void br_check_code_callback(uc_engine *uc, uint64_t address, uint32_t size, void *user_data) {
    BrHookContext *ctx = (BrHookContext *) user_data;

    // 记录地址到循环缓冲区
    ctx->recent_addresses[ctx->index] = address;
    ctx->index = (ctx->index + 1) % 50;
    if (ctx->count < 50) {
        ctx->count++;
    }
}

/* ==================== MEM钩子回调 ==================== #1#
static bool br_check_mem_callback(uc_engine *uc, uc_mem_type type,
                                               uint64_t addr, int size,
                                               int64_t val, void *data) {
    BrHookContext *ctx = (BrHookContext *) data;

    fprintf(stderr, "[!] Triggered UC_HOOK_MEM_FETCH_UNMAPPED at 0x%"PRIx64"\n", addr);
    fprintf(stderr, "Last %d executed CODE addresses:\n", ctx->count);

    // 逆序输出最近地址
    for (int i = 0; i < ctx->count; i++) {
        int pos = (ctx->index - 1 - i + 50) % 50; // 计算缓冲区位置
        fprintf(stderr, "  [%d] 0x%"PRIx64"\n", i, ctx->recent_addresses[pos]);
    }
    return false;
}

/* ==================== JNI 接口 ==================== #1#
JNIEXPORT jlong JNICALL Java_com_github_unidbg_arm_backend_unicorn_Unicorn_enableBrCheckHook(
    JNIEnv *env, jclass cls, jlong handle, jlong begin, jlong end) {
    t_unicorn unicorn = (t_unicorn) handle;
    uc_engine *uc = unicorn->uc;

    // 参数校验
    if (!uc || begin >= end) {
        jclass ex_cls = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
        (*env)->ThrowNew(env, ex_cls, "Invalid address range [begin >= end]");
        return -1;
    }

    // 分配上下文
    BrHookContext *ctx = malloc(sizeof(BrHookContext));
    if (!ctx) {
        jclass ex_cls = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
        (*env)->ThrowNew(env, ex_cls, "Allocate BrHookContext failed");
        return -1;
    }
    memset(ctx, 0, sizeof(BrHookContext));
    ctx->index = 0;
    ctx->count = 0;

    // 获取架构
    uc_err err = uc_ctl_get_arch(uc, &ctx->arch);
    if (err != UC_ERR_OK) {
        free(ctx);
        jclass ex_cls = (*env)->FindClass(env, "com/github/unidbg/arm/backend/unicorn/UnicornException");
        (*env)->ThrowNew(env, ex_cls, uc_strerror(err));
        return -1;
    }

    // 仅支持 ARM64
    if (ctx->arch != UC_ARCH_ARM64) {
        free(ctx);
        jclass ex_cls = (*env)->FindClass(env, "java/lang/UnsupportedOperationException");
        (*env)->ThrowNew(env, ex_cls, "Only ARM64 is supported");
        return -1;
    }

    // 初始化上下文
    ctx->uc = uc;
    ctx->begin = (uint64_t) begin;
    ctx->end = (uint64_t) end;

    // 注册MEM钩子
    err = uc_hook_add(uc, &ctx->mem_hh, UC_HOOK_MEM_FETCH_UNMAPPED,
                      br_check_mem_callback, ctx,1,0);
    if (err != UC_ERR_OK) {
        uc_hook_del(uc, ctx->mem_hh); // 清理已注册的CODE钩子
        free(ctx);
        jclass ex_cls = (*env)->FindClass(env, "com/github/unidbg/arm/backend/unicorn/UnicornException");
        (*env)->ThrowNew(env, ex_cls, uc_strerror(err));
        return -1;
    }

    // 注册CODE钩子
    err = uc_hook_add(uc, &ctx->code_hh, UC_HOOK_CODE, br_check_code_callback,
                      ctx, 1,0);
    if (err != UC_ERR_OK) {
        free(ctx);
        jclass ex_cls = (*env)->FindClass(env, "com/github/unidbg/arm/backend/unicorn/UnicornException");
        (*env)->ThrowNew(env, ex_cls, uc_strerror(err));
        return -1;
    }

    return (jlong) (intptr_t) ctx;
}
*/
