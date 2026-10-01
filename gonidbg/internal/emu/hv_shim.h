// hv_shim.h: macOS arm64 Hypervisor.framework backend, ported from unidbg's
// backend/hypervisor. See docs/gsign/evidence/hypervisor-unidbg-design.md.
//
// Guest instructions execute at EL0 through 4KiB stage-1 tables. Normal memory
// attributes permit native exclusive accesses. A privileged vector page turns
// exceptions into HVC exits and provides a TLB invalidation stub. Stage-2 uses
// 16KiB host backing pages; its permissions do not replace stage-1 permissions.
#ifndef HV_SHIM_H
#define HV_SHIM_H

#include <stdint.h>

// Register ids. The X0..X30 / SP / PC / NZCV / TPIDR ordering matches the Go
// side's emu.Reg constants; HVSHIM_REG_LR and above are shim-local.
enum {
	HVSHIM_REG_X0 = 0,
	HVSHIM_REG_SP = 31,
	HVSHIM_REG_PC = 32,
	HVSHIM_REG_NZCV = 33,
	HVSHIM_REG_TPIDR_EL0 = 34,
	HVSHIM_REG_LR = 35,
	HVSHIM_REG_CPSR = 36,
};

// Return codes. HV_ERR_RUN means the guest faulted in a way that was not
// handled and the run cannot continue.
enum {
	HV_OK = 0,
	HV_ERR = -1,
	HV_ERR_RUN = -2,
	HV_ERR_NOMEM = -3,
	HV_ERR_REG = -4,
	// The address is outside every page this engine has mapped. Reads never
	// report this (they zero-fill, like dynarmic); writes do, so the caller can
	// map the page on demand (dynarmic's write path creates pages the same way).
	HV_ERR_UNMAPPED = -5,
};

struct hv_engine;

// One engine per guest CPU context. Multiple engines share the process-wide VM
// and address space, so every IPA must be owned by exactly one engine.
struct hv_engine *hv_new(void);
void hv_free(struct hv_engine *e);
// Inspect initialization on the owning thread before any guest operations.
const char *hv_init_error(struct hv_engine *e);

// Human readable reason for the last failure, or "" if none.
const char *hv_last_error(void);

// Backing allocation uses 16KiB alignment. hv_mem_permissions sets hardware
// stage-1 access in 4KiB units; zero removes the PTE. W without R is unsupported.
int hv_mem_map(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot);
// hv_shared_alloc registers host memory that guest ranges can be aliased onto.
// It maps the region at a fresh stage-2 identity and returns both the host
// pointer and that identity, through host_out and hpa_out.
int hv_shared_alloc(struct hv_engine *e, uint64_t size, void **host_out, uint64_t *hpa_out);
// hv_mem_alias_bytes makes guest [addr,addr+size) translate to physical pa, so
// two ranges given the same physical observe one set of bytes: real MAP_SHARED.
// The range borrows that memory and unmap must not release it.
int hv_mem_alias_bytes(struct hv_engine *e, uint64_t addr, uint64_t pa, uint64_t size, uint32_t prot);
int hv_mem_unmap(struct hv_engine *e, uint64_t addr, uint64_t size);
int hv_mem_permissions(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot);
int hv_mem_protect(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot);
// Both return HV_ERR when any page in the range is unmapped, rather than
// silently zero-filling.
int hv_mem_read(struct hv_engine *e, uint64_t addr, void *dst, uint64_t n);
int hv_mem_write(struct hv_engine *e, uint64_t addr, const void *src, uint64_t n);

// Registers.
int hv_reg_read(struct hv_engine *e, int regid, uint64_t *val);
int hv_reg_write(struct hv_engine *e, int regid, uint64_t val);
// Reads the whole file in one call: [0..30] = x0..x30, [31] = sp, [32] = pc,
// [33] = nzcv (full SPSR_EL1).
int hv_read_gpregs(struct hv_engine *e, uint64_t *out);

// Run at `begin` until the guest's PC reaches `until`, or until the guest
// cannot continue. Returns HV_OK when the run ended, or HV_ERR_RUN with
// hv_last_error() set to the reason.
int hv_emu_start(struct hv_engine *e, uint64_t begin, uint64_t until);
int hv_emu_stop(struct hv_engine *e);

// No-op: this backend has no translated code cache.
void hv_flush_cache(struct hv_engine *e);

// Register-file snapshots for the cooperative scheduler.
void *hv_context_alloc(void);
void hv_context_free(void *ctx);
int hv_context_save(struct hv_engine *e, void *ctx);
int hv_context_restore(struct hv_engine *e, void *ctx);

// The Go trampoline that services a trapped guest exception. `cbid` is the
// opaque id the Go side registered; `swi` is the guest's SVC immediate when the
// trap came from one, else 0.
void hv_set_intr_cb(struct hv_engine *e, uint64_t cbid);
extern void goHvIntrHook(uint64_t cbid, uint32_t swi);

// Diagnostics.
int hv_vm_supported(void);

#endif
