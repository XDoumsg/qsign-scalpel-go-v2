#ifndef GONIDBG_KVM_SHIM_H
#define GONIDBG_KVM_SHIM_H
#include <stdint.h>
/* Mainline Linux ARM64 KVM, 4KB hosts only. Calls are owner-serialized except
 * emu_stop; the owner must keep the engine alive until Stop returns.
 * Guest addresses below 0xff00000000, 4KB-aligned mappings, prot=R1/W2/X4.
 * Private [0xff00000000, 1<<40) is unavailable to clients. Backing uses retained
 * 2MB arenas (one memslot each): partial unmaps invalidate stage1 pages and
 * zero their backing, but slots/arenas are reclaimed only at engine free.
 * Capacity is bounded by KVM's memslot count and a 16MB page-table pool.
 * Write implies read (ARM AP cannot encode write-only); execute-only is not
 * supported. No SVE, PAC, MTE or guest EL1 API. Contexts are register snapshots,
 * not VM/memory snapshots, and must be restored to the engine that saved them.
 */
enum { GKVM_REG_X0=0, GKVM_REG_SP=31, GKVM_REG_PC=32, GKVM_REG_NZCV=33,
       GKVM_REG_TPIDR_EL0=34, GKVM_REG_LR=35, GKVM_REG_CPSR=36 };
enum { GKVM_OK=0, GKVM_ERR=-1, GKVM_ERR_RUN=-2, GKVM_ERR_NOMEM=-3,
       GKVM_ERR_REG=-4, GKVM_ERR_UNMAPPED=-5 };
struct gkvm_engine;
struct gkvm_engine *gkvm_new(void);
void gkvm_free(struct gkvm_engine *);
const char *gkvm_last_error(void); /* Thread-local, including new() failures. */
uint64_t gkvm_thread_id(void);
/* Process-wide reserved kick signal. Go must os/signal.Notify this signal
 * before new(), retaining that registration while any engine exists. Native
 * callers must install a returning handler themselves (without SA_RESTART).
 * This shim never replaces the host signal handler. */
int gkvm_stop_signal(void);
int gkvm_vm_supported(void);
int gkvm_reg_read(struct gkvm_engine *, int, uint64_t *);
int gkvm_reg_write(struct gkvm_engine *, int, uint64_t);
int gkvm_read_gpregs(struct gkvm_engine *, uint64_t *); /* 34 uint64_t values */
int gkvm_mem_map(struct gkvm_engine *, uint64_t, uint64_t, uint32_t);
int gkvm_mem_unmap(struct gkvm_engine *, uint64_t, uint64_t);
int gkvm_mem_protect(struct gkvm_engine *, uint64_t, uint64_t, uint32_t);
int gkvm_mem_read(struct gkvm_engine *, uint64_t, void *, uint64_t);
int gkvm_mem_write(struct gkvm_engine *, uint64_t, const void *, uint64_t);
int gkvm_prepare_start(struct gkvm_engine *);
int gkvm_emu_start(struct gkvm_engine *, uint64_t, uint64_t);
int gkvm_emu_stop(struct gkvm_engine *);
int gkvm_flush_cache(struct gkvm_engine *);
void *gkvm_context_alloc(void);
void gkvm_context_free(void *);
int gkvm_context_save(struct gkvm_engine *, void *);
int gkvm_context_restore(struct gkvm_engine *, void *);
void gkvm_set_intr_cb(struct gkvm_engine *, uint64_t);
extern void goKvmIntrHook(uint64_t, uint32_t);
/* Optional memory fault hook: return nonzero after mapping/handling to retry. */
extern int goKvmMemInvalidHook(uint64_t, uint32_t, uint64_t, uint32_t, int64_t);
#endif
