#include "hook.h"
#include "khash.h"
#include <unicorn/unicorn.h>
void armeb_uc_init() {
    fprintf(stderr, "Unsupported armeb\n");
    abort();
}
void arm64eb_uc_init() {
    fprintf(stderr, "Unsupported arm64eb\n");
    abort();
}
void arm64eb_context_reg_read() {
    fprintf(stderr, "Unsupported arm64eb\n");
    abort();
}
void arm64eb_context_reg_write() {
    fprintf(stderr, "Unsupported arm64eb\n");
    abort();
}
void ARM64_REGS_STORAGE_SIZE_aarch64eb() {
    fprintf(stderr, "Unsupported aarch64eb\n");
    abort();
}