//go:build hypervisor && darwin && arm64

// hv_shim: macOS arm64 Hypervisor.framework backend, ported from unidbg's
// backend/hypervisor (see docs/gsign/evidence/hypervisor-unidbg-design.md).
//
// Layout of the guest address space this shim requires:
//
//   0xf0000000  VBAR_EL1 vector page (see install_vector)
//   0xe00000000 private stage-1 translation tables (not mapped into guest VA)
//   Guest VAs use independent backing IPAs from 0xc00000000 upward.
#include "hv_shim.h"

#include <Hypervisor/hv_vcpu.h>
#include <Hypervisor/hv_vm.h>
#include <Hypervisor/hv_vm_config.h>

#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// The host page on Apple Silicon is 16 KiB and the framework maps in whole host
// pages, so 16 KiB is the mapping granule. unidbg names this HVF_PAGE_SIZE.
#define HV_PAGE_BITS 14
#define HV_PAGE_SIZE (1ULL << HV_PAGE_BITS)
#define HV_PAGE_MASK (HV_PAGE_SIZE - 1)

// unidbg's Hypervisor.REG_VBAR_EL1. The vector stub lives here.
#define HV_VBAR_EL1 0xf0000000ULL
// Size of one vector table; reg_read_pc64 treats a PC inside it as "stopped in
// the stub" and reports ELR_EL1 instead.
#define HV_VBAR_SIZE 0x1000ULL
#define HV_TLB_STUB 0x800ULL
#define HV_PT_BASE 0xe00000000ULL
#define HV_GUEST_PAGE_SIZE 0x1000ULL
#define HV_PTE_ADDR 0x0000fffffffff000ULL

// Offsets into the vector table. 0x400 is "Synchronous, current EL = EL0",
// which is the only entry the guest can reach, since the guest runs at EL0.
#define HV_VECTOR_SYNC_EL0 0x400

// Exception classes in ESR_EL1[31:26] / hv_vcpu_exit_t.exception.syndrome.
#define EC_AA64_SVC 0x15
#define EC_AA64_HVC 0x16
#define EC_SYSTEMREGISTER 0x18
#define EC_INSNABORT 0x20
#define EC_DATAABORT 0x24

// PSTATE for the guest: AArch64 EL0t with DAIF masked. Matches unidbg's
// PSR_D_BIT|PSR_A_BIT|PSR_I_BIT|PSR_F_BIT|PSR_MODE_EL0t.
#define HV_CPSR_EL0T 0x3c0u
#define HV_NZCV_MASK 0xf0000000ull

// HCR_EL2.DC overrides stage-1 translation when set.
#define HCR_EL2_DC (1ull << 12)

// SCTLR_EL1 with the stage-1 MMU OFF (bit0 M clear), C and I set. unidbg uses
// exactly this value.
#define HV_SCTLR_EL1_MMU_OFF 0x4c5d864ull

// One host-sized backing page; ipa is the guest VA base (legacy field name),
// physical is the distinct stage-2 IPA, and host is its writable host view.
struct hv_page {
	uint64_t ipa; // guest virtual host-page base
	uint64_t physical;
	void *host;
	uint32_t prot;
	// shared_src is the guest VA this page was aliased onto (0 when the page
	// owns its memory). An aliased page reuses the source's physical address in
	// stage-1, so both guest VAs reach the same bytes, and it must not release
	// the host allocation when it is unmapped.
	uint64_t shared_src;
};

struct hv_pt_page {
	uint64_t ipa;
	uint64_t *host;
};

struct hv_engine {
	hv_vcpu_t vcpu;
	hv_vcpu_exit_t *exit;
	int have_vcpu;
	struct hv_page *pages;
	size_t npages, cap;
	int vm_ref;  // this engine holds a reference on the process-wide VM
	uint64_t cbid;
	int stop;
	volatile int running;    // inside the run loop (between lock and unlock)
	volatile int in_run_call; // hv_vcpu_run is currently executing
	pthread_t run_thread;    // thread currently inside hv_emu_start
	pthread_t owner;
	// SP_EL0, CPACR_EL1, TPIDR_EL0 and TPIDRRO_EL0 are not part of the vCPU
	// context on macOS 15+, so they are kept here and written back before every
	// hv_vcpu_run, exactly as unidbg does.
	uint64_t sp, cpacr, tpidr, tpidrro;
	struct hv_pt_page *pt;
	size_t npt, ptcap;
	int pt_dirty;
	// shared records the stage-2 identities this engine allocated through
	// hv_shared_alloc. They are not in pages[], because a shared region may
	// outlive any particular guest mapping of it (that is the point: several
	// ranges share one buffer). Without this list, closing the engine would
	// leave the region mapped in the VM and leak its host memory.
	uint64_t *shared;
	size_t nshared, sharedcap;
	char err[192];
};

// hv_vm_create is once per process. unidbg creates it in a library constructor
// and destroys it in the destructor; here the first engine creates it and the
// last one to leave destroys it.
static pthread_mutex_t vm_mu = PTHREAD_MUTEX_INITIALIZER;
static int vm_refs = 0;

// One VM means one IPA -> host mapping for the whole process. Every engine's
// page table is therefore a view of shared state; the process-wide table below
// owns the allocations and tracks how many engines reference each one.
static pthread_mutex_t hv_mu = PTHREAD_MUTEX_INITIALIZER;

struct hv_shared_page {
	uint64_t ipa; // guest virtual host-page base
	uint64_t physical;
	void *host;
	uint32_t prot;
	int refs;
};

static struct hv_shared_page *g_pages;
static size_t g_npages, g_cap;
static uint64_t next_physical = 0xc00000000ULL;

// Set by the most recent failure, read through hv_last_error(). Guarded by
// hv_mu for the duration of an emu_start.
static char g_err[192];

const char *hv_last_error(void) { return g_err; }

static void set_err(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void set_err(const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(g_err, sizeof(g_err), fmt, ap);
	va_end(ap);
}

static uint32_t flags_for(uint32_t prot) {
	hv_memory_flags_t f = 0;
	if (prot & 1) f |= HV_MEMORY_READ;
	if (prot & 2) f |= HV_MEMORY_WRITE;
	if (prot & 4) f |= HV_MEMORY_EXEC;
	return f;
}

static struct hv_page *find_page(struct hv_engine *e, uint64_t ipa) {
	for (size_t i = 0; i < e->npages; i++) {
		if (e->pages[i].ipa == ipa) return &e->pages[i];
	}
	return NULL;
}

static struct hv_shared_page *global_page(uint64_t ipa) {
	for (size_t i = 0; i < g_npages; i++) {
		if (g_pages[i].ipa == ipa) return &g_pages[i];
	}
	return NULL;
}

// Drops one engine's claim on a shared page. The VM mapping and the host
// allocation go away only when the last engine releases it.
static void release_page(uint64_t ipa) {
	for (size_t i = 0; i < g_npages; i++) {
		if (g_pages[i].ipa != ipa) continue;
		if (--g_pages[i].refs > 0) return;
		hv_vm_unmap(g_pages[i].physical, HV_PAGE_SIZE);
		munmap(g_pages[i].host, HV_PAGE_SIZE);
		g_pages[i] = g_pages[--g_npages];
		return;
	}
}

// The stage-1 MMU supplies Normal memory through MAIR_EL1. HCR_EL2.DC
// must be clear: DC=1 disables stage-1 translation regardless of SCTLR.M.
#define HV_CONTROL_FIELD_HCR_EL2 0

typedef hv_return_t (*hv_get_control_field_fn)(hv_vcpu_t, int, uint64_t *);
typedef hv_return_t (*hv_set_control_field_fn)(hv_vcpu_t, int, uint64_t);

static hv_get_control_field_fn hv_get_control_field;
static hv_set_control_field_fn hv_set_control_field;

static void resolve_control_field_api(void) {
	if (hv_get_control_field) return;
	hv_get_control_field = (hv_get_control_field_fn)dlsym(RTLD_DEFAULT, "_hv_vcpu_get_control_field");
	hv_set_control_field = (hv_set_control_field_fn)dlsym(RTLD_DEFAULT, "_hv_vcpu_set_control_field");
}

// Returns HV_OK when stage-1 translation is not overridden by HCR_EL2.DC.
static int enable_stage1_control(struct hv_engine *e) {
	resolve_control_field_api();
	if (!hv_get_control_field || !hv_set_control_field) {
		// Refuse initialization if we cannot establish that stage-1 is active.
		snprintf(e->err, sizeof(e->err),
			"Hypervisor.framework does not export _hv_vcpu_get/set_control_field "
			"(get=%p set=%p); cannot clear HCR_EL2.DC for stage-1 translation",
			(void *)hv_get_control_field, (void *)hv_set_control_field);
		return HV_ERR;
	}
	uint64_t hcr = 0;
	hv_return_t r = hv_get_control_field(e->vcpu, HV_CONTROL_FIELD_HCR_EL2, &hcr);
	if (r != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "hv_vcpu_get_control_field(HCR_EL2): hv error 0x%x", (unsigned)r);
		return HV_ERR;
	}
	if (!(hcr & HCR_EL2_DC)) return HV_OK;
	r = hv_set_control_field(e->vcpu, HV_CONTROL_FIELD_HCR_EL2, hcr & ~HCR_EL2_DC);
	if (r != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "hv_vcpu_set_control_field(HCR_EL2.DC): hv error 0x%x", (unsigned)r);
		return HV_ERR;
	}
	return HV_OK;
}

// Each translation table occupies its own stage-2 host page. It has no
// stage-1 VA mapping, so EL0 cannot inspect or modify translation descriptors.
static uint64_t *pt_host(struct hv_engine *e, uint64_t ipa) {
	for (size_t i = 0; i < e->npt; i++) if (e->pt[i].ipa == ipa) return e->pt[i].host;
	return NULL;
}

static uint64_t new_pt(struct hv_engine *e) {
	uint64_t ipa = HV_PT_BASE + e->npt * HV_PAGE_SIZE;
	if (ipa >= (1ULL << 36)) return 0;
	if (e->npt == e->ptcap) {
		size_t cap = e->ptcap ? e->ptcap * 2 : 64;
		void *p = realloc(e->pt, cap * sizeof(*e->pt));
		if (!p) return 0;
		e->pt = p;
		e->ptcap = cap;
	}
	void *host = mmap(NULL, HV_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (host == MAP_FAILED) return 0;
	hv_return_t r = hv_vm_map(host, ipa, HV_PAGE_SIZE, HV_MEMORY_READ);
	if (r != HV_SUCCESS) { munmap(host, HV_PAGE_SIZE); return 0; }
	e->pt[e->npt++] = (struct hv_pt_page){ipa, host};
	return ipa;
}

static int set_pte(struct hv_engine *e, uint64_t va, uint32_t prot, int vector) {
	uint64_t *table = e->pt[0].host;
	for (int shift = 39; shift > 12; shift -= 9) {
		uint64_t *entry = &table[(va >> shift) & 511];
		if (!*entry) {
			uint64_t ipa = new_pt(e);
			if (!ipa) { set_err("stage-1 table allocation failed"); return HV_ERR_NOMEM; }
			*entry = ipa | 3;
		}
		table = pt_host(e, *entry & HV_PTE_ADDR);
		if (!table) { set_err("invalid stage-1 table"); return HV_ERR; }
	}
	struct hv_page *backing = find_page(e, va & ~HV_PAGE_MASK);
	uint64_t pa = backing ? backing->physical + (va & HV_PAGE_MASK) : 0;
	if (prot && !backing) { set_err("stage-1 backing missing"); return HV_ERR; }
	uint64_t pte = 0;
	if (prot) {
		// AF, inner shareable, AttrIndx=0 (Normal WB). AP[1] permits EL0
		// data; AP[2] disables writes. EL0 instruction permission is UXN.
		pte = pa | 3 | (1ULL << 10) | (3ULL << 8);
		if (prot & 1) pte |= 1ULL << 6;
		if (!(prot & 2)) pte |= 1ULL << 7;
		if (!(prot & 4)) pte |= 1ULL << 54;
		pte |= 1ULL << 53; // no privileged execution from guest pages
		if (vector) pte = pa | 3 | (1ULL << 10) | (3ULL << 8) | (1ULL << 7) | (1ULL << 54);
	}
	table[(va >> 12) & 511] = pte;
	e->pt_dirty = 1;
	return HV_OK;
}

int hv_mem_permissions(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot) {
	if ((addr | size) & 4095 || !size || addr >= (1ULL << 48) || size > (1ULL << 48) - addr ||
	    (prot & ~7u) || ((prot & 2) && !(prot & 1))) {
		set_err("unsupported stage-1 range or write-without-read protection");
		return HV_ERR;
	}
	pthread_mutex_lock(&hv_mu);
	int rc = HV_OK;
	for (uint64_t va = addr; va < addr + size; va += HV_GUEST_PAGE_SIZE) {
		if ((rc = set_pte(e, va, prot, 0)) != HV_OK) break;
	}
	pthread_mutex_unlock(&hv_mu);
	return rc;
}

static int init_stage1(struct hv_engine *e) {
	if (!new_pt(e)) { snprintf(e->err, sizeof(e->err), "allocate stage-1 root failed"); return HV_ERR; }
	// 48-bit VA, TTBR0 only, 4KiB granule, 36-bit PA, WBWA inner-shareable walks.
	uint64_t tcr = 16 | (1ULL << 8) | (1ULL << 10) | (3ULL << 12) | (1ULL << 23) | (1ULL << 32);
	if (enable_stage1_control(e) != HV_OK) return HV_ERR;
	if (hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_MAIR_EL1, 0xff) != HV_SUCCESS ||
	    hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_TCR_EL1, tcr) != HV_SUCCESS ||
	    hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_TTBR0_EL1, e->pt[0].ipa) != HV_SUCCESS ||
	    hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SCTLR_EL1, HV_SCTLR_EL1_MMU_OFF | 1) != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "configure 4KiB stage-1 translation failed");
		return HV_ERR;
	}
	return HV_OK;
}

// --- VBAR_EL1 vector stub ----------------------------------------------------
//
// The guest runs at EL0, so a guest `svc` is taken to EL1 and lands in this
// table. Every slot is `brk #0x88`; the "Synchronous, from EL0" slot is
// `hvc #0` then `eret`. The hvc traps to the host with EC 0x16, the host
// services the call, and the eret resumes the guest at ELR_EL1.
//
// ESR_EL1 still holds the guest's own SVC syndrome at that point, so the
// syscall immediate is recovered from ESR_EL1, not from the hvc.
// Writes the vector stub into an already-mapped page. Must be called with
// hv_mu held: it touches the engine's page table but never the VM.
static int write_vector_locked(struct hv_engine *e) {
	struct hv_page *p = find_page(e, HV_VBAR_EL1);
	if (!p) {
		snprintf(e->err, sizeof(e->err), "VBAR_EL1 vector page at 0x%llx is not mapped", (unsigned long long)HV_VBAR_EL1);
		return HV_ERR;
	}
	uint32_t *v = p->host;
	for (uint64_t i = 0; i < HV_PAGE_SIZE / 4; i++) v[i] = 0xd4201100u; // brk #0x88
	v[HV_VECTOR_SYNC_EL0 / 4 + 0] = 0xd4000002u; // hvc #0
	v[HV_VECTOR_SYNC_EL0 / 4 + 1] = 0xd69f03e0u; // eret
	v[HV_TLB_STUB / 4 + 0] = 0xd5033f9fu; // dsb sy
	v[HV_TLB_STUB / 4 + 1] = 0xd508871fu; // tlbi vmalle1
	v[HV_TLB_STUB / 4 + 2] = 0xd5033f9fu; // dsb sy
	v[HV_TLB_STUB / 4 + 3] = 0xd5033fdfu; // isb
	v[HV_TLB_STUB / 4 + 4] = 0xd69f03e0u; // eret
	return HV_OK;
}

// Maps the vector page and fills it in. Called once, from hv_new, and also from
// hv_emu_start before the lock is taken.
static int install_vector(struct hv_engine *e) {
	if (!find_page(e, HV_VBAR_EL1)) {
		if (hv_mem_map(e, HV_VBAR_EL1, HV_PAGE_SIZE, 5 /* r-x */) != HV_OK) {
			snprintf(e->err, sizeof(e->err), "failed to map the VBAR_EL1 vector page at 0x%llx", (unsigned long long)HV_VBAR_EL1);
			return HV_ERR;
		}
	}
	pthread_mutex_lock(&hv_mu);
	int rc = set_pte(e, HV_VBAR_EL1, 5, 1);
	if (rc == HV_OK) rc = write_vector_locked(e);
	pthread_mutex_unlock(&hv_mu);
	return rc;
}

// --- engine lifecycle --------------------------------------------------------

int hv_vm_supported(void) {
	resolve_control_field_api();
	return hv_get_control_field != NULL && hv_set_control_field != NULL;
}

static int ensure_vm(struct hv_engine *e) {
	pthread_mutex_lock(&vm_mu);
	if (vm_refs == 0) {
		// Default config, like unidbg. EL2 is disabled when the symbol exists:
		// this machine reports no EL2 support anyway, and the guest runs at
		// EL0/EL1 only.
		hv_vm_config_t cfg = hv_vm_config_create();
		typedef hv_return_t (*set_el2_fn)(hv_vm_config_t, bool);
		set_el2_fn set_el2 = (set_el2_fn)dlsym(RTLD_DEFAULT, "hv_vm_config_set_el2_enabled");
		if (set_el2 && cfg) set_el2(cfg, false);
		hv_return_t r = hv_vm_create(cfg);
		if (r != HV_SUCCESS) {
			snprintf(e->err, sizeof(e->err), "hv_vm_create: hv error 0x%x", (unsigned)r);
			pthread_mutex_unlock(&vm_mu);
			return HV_ERR;
		}
	}
	vm_refs++;
	pthread_mutex_unlock(&vm_mu);
	e->vm_ref = 1;
	return HV_OK;
}

struct hv_engine *hv_new(void) {
	struct hv_engine *e = calloc(1, sizeof(*e));
	if (!e) return NULL;
	e->cpacr = 3ull << 20; // FPEN: the guest uses the SIMD registers

	if (hv_vm_supported() == 0) {
		snprintf(e->err, sizeof(e->err),
			"Hypervisor.framework does not export _hv_vcpu_get/set_control_field");
		return e; // hv_emu_start reports the error; hv_new stays non-NULL so Go sees a message
	}

	if (ensure_vm(e) != HV_OK) return e;

	hv_return_t r = hv_vcpu_create(&e->vcpu, &e->exit, NULL);
	if (r != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "hv_vcpu_create: hv error 0x%x", (unsigned)r);
		return e;
	}
	e->have_vcpu = 1;
	e->owner = pthread_self();
	if (init_stage1(e) != HV_OK) return e;

	// One-time vCPU setup, mirroring unidbg's get_hypervisor_cpu().

	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_CNTV_CVAL_EL0, 0);
	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_CNTV_CTL_EL0, 0);
	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_CNTKCTL_EL1, 0x303);
	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_MIDR_EL1, 0x410fd083);
	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_ID_AA64MMFR0_EL1, 0x5);
	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_ID_AA64MMFR2_EL1, 0x10000);
	hv_vcpu_set_vtimer_offset(e->vcpu, 0);
	hv_vcpu_set_trap_debug_exceptions(e->vcpu, false);


	// Point the CPU at the vector table. Mapping it is not enough.
	hv_return_t vr = hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_VBAR_EL1, HV_VBAR_EL1);
	if (vr != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "set VBAR_EL1: hv error 0x%x", (unsigned)vr);
		return e;
	}
	return e;
}

const char *hv_init_error(struct hv_engine *e) {
	if (!e) return "engine allocation failed";
	if (e->err[0]) return e->err;
	if (!e->vm_ref || !e->have_vcpu) return "VM/vCPU initialization incomplete";
	return "";
}

void hv_free(struct hv_engine *e) {
	if (!e) return;
	if (e->have_vcpu) {
		if (pthread_equal(e->owner, pthread_self())) {
			pthread_mutex_lock(&hv_mu);
			for (size_t i = 0; i < e->npages; i++) {
				// Aliased pages borrow the source's memory; releasing them here
				// would unmap a page the source still owns.
				if (e->pages[i].shared_src == 0) release_page(e->pages[i].ipa & ~HV_PAGE_MASK);
			}
			e->npages = 0;
			pthread_mutex_unlock(&hv_mu);
		}
		hv_vcpu_destroy(e->vcpu);
		e->have_vcpu = 0;
	}
	for (size_t i = 0; i < e->npt; i++) {
		hv_vm_unmap(e->pt[i].ipa, HV_PAGE_SIZE);
		munmap(e->pt[i].host, HV_PAGE_SIZE);
	}
	free(e->pt);
	free(e->pages);
	// Release shared regions this engine allocated: each was hv_vm_map'd and its
	// host memory munmap'd here, so closing the engine leaves no VM mapping and
	// no leaked allocation behind.
	if (e->nshared) {
		pthread_mutex_lock(&hv_mu);
		for (size_t i = 0; i < e->nshared; i++) release_page(e->shared[i]);
		pthread_mutex_unlock(&hv_mu);
		free(e->shared);
		e->shared = NULL;
		e->nshared = 0;
		e->sharedcap = 0;
	}
	pthread_mutex_lock(&vm_mu);
	if (e->vm_ref) {
		e->vm_ref = 0;
		if (--vm_refs == 0) {
			hv_vm_destroy();
			next_physical = 0xc00000000ULL;
			// The VM is gone, so its stage-2 mappings are gone with it, but the
			// bookkeeping that described them is process-wide. Keep it in step:
			// leaving stale entries behind makes the next VM's first allocations
			// collide with dead pages, so a later map/alias resolves to a host
			// pointer from the previous VM and silently reads the wrong bytes.
			pthread_mutex_lock(&hv_mu);
			for (size_t i = 0; i < g_npages; i++) {
				if (g_pages[i].host) munmap(g_pages[i].host, HV_PAGE_SIZE);
			}
			g_npages = 0;
			pthread_mutex_unlock(&hv_mu);
		}
	}
	pthread_mutex_unlock(&vm_mu);
	free(e);
}

// --- guest memory ------------------------------------------------------------
//
// unidbg rejects unaligned requests outright (mem_map returns 1 for an
// unaligned address and 2 for a size that is not a whole number of pages)
// instead of rounding them out. That strictness is deliberate: silently
// rounding hides alignment bugs in the caller and, once the granule changes,
// maps memory the caller never asked for.

// map_locked is hv_mem_map's body with hv_mu already held. The run loop holds
// hv_mu for the whole of hv_emu_start, and it needs to map pages on demand when
// the guest faults, so it must call this rather than hv_mem_map: hv_mu is not
// recursive and taking it again deadlocks the owning thread.
static int map_locked(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot) {
	for (uint64_t ipa = addr; ipa < addr + size; ipa += HV_PAGE_SIZE) {
		if (find_page(e, ipa)) {
			snprintf(e->err, sizeof(e->err), "mem_map: 0x%llx is already mapped", (unsigned long long)ipa);
			return HV_ERR;
		}
		void *host;
		uint64_t physical;
		struct hv_shared_page *gp = global_page(ipa);
		if (gp) {
			// Another engine already mapped this IPA. One VM means one
			// IPA -> host page, so reuse it: mapping again would give the CPU
			// a different page than the one the other engine writes.
			host = gp->host;
			physical = gp->physical;
			gp->refs++;
		} else {
			host = mmap(NULL, HV_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
			if (host == MAP_FAILED) {
				snprintf(e->err, sizeof(e->err), "mmap(%llu) for ipa 0x%llx failed: %s",
					(unsigned long long)HV_PAGE_SIZE, (unsigned long long)ipa, strerror(errno));
				return HV_ERR_NOMEM;
			}
			physical = next_physical;
			if (physical >= HV_PT_BASE) { munmap(host, HV_PAGE_SIZE); return HV_ERR_NOMEM; }
			next_physical += HV_PAGE_SIZE;
			hv_return_t r = hv_vm_map(host, physical, HV_PAGE_SIZE, flags_for(7));
			if (r != HV_SUCCESS) {
				munmap(host, HV_PAGE_SIZE);
				snprintf(e->err, sizeof(e->err), "hv_vm_map(ipa=0x%llx, %llu, prot=0x%x): hv error 0x%x",
					(unsigned long long)ipa, (unsigned long long)HV_PAGE_SIZE, prot, (unsigned)r);
				return HV_ERR;
			}
			if (g_npages == g_cap) {
				size_t nc = g_cap ? g_cap * 2 : 256;
				struct hv_shared_page *np = realloc(g_pages, nc * sizeof(*np));
				if (!np) {
					hv_vm_unmap(physical, HV_PAGE_SIZE);
					munmap(host, HV_PAGE_SIZE);
					return HV_ERR_NOMEM;
				}
				g_pages = np;
				g_cap = nc;
			}
			g_pages[g_npages++] = (struct hv_shared_page){ipa, physical, host, prot, 1};
		}
		if (e->npages == e->cap) {
			size_t ncap = e->cap ? e->cap * 2 : 256;
			struct hv_page *np = realloc(e->pages, ncap * sizeof(*np));
			if (!np) return HV_ERR_NOMEM;
			e->pages = np;
			e->cap = ncap;
		}
		e->pages[e->npages++] = (struct hv_page){ipa, physical, host, prot};
	}
	return HV_OK;
}

int hv_mem_map(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot) {
	// hv_new preserves an engine on initialization failure; do not overwrite
	// the originating error with a secondary hv_vm_map failure.
	if (!e->vm_ref) { memcpy(g_err, e->err, sizeof(g_err)); return HV_ERR; }
	if (addr & HV_PAGE_MASK) {
		snprintf(e->err, sizeof(e->err), "mem_map: address 0x%llx is not %llu-byte aligned",
			(unsigned long long)addr, (unsigned long long)HV_PAGE_SIZE);
		return HV_ERR;
	}
	if (size == 0 || (size & HV_PAGE_MASK)) {
		snprintf(e->err, sizeof(e->err), "mem_map: size 0x%llx is not a nonzero multiple of %llu",
			(unsigned long long)size, (unsigned long long)HV_PAGE_SIZE);
		return HV_ERR;
	}
	pthread_mutex_lock(&hv_mu);
	int rc = map_locked(e, addr, size, prot);
	if (rc != HV_OK) { memcpy(g_err, e->err, sizeof(g_err)); }
	pthread_mutex_unlock(&hv_mu);
	return rc;
}

// hv_shared_alloc registers host memory that guest ranges can be aliased onto.
// It allocates one host page-aligned region, maps it into the VM at a fresh
// stage-2 identity, and returns both the host pointer and that identity. Callers
// then point guest ranges at it with hv_mem_alias_bytes, so every range reaches
// the same bytes: real MAP_SHARED.
//
// The region stays owned by the global page table and is released through the
// usual release_page path when the engine tears down.
int hv_shared_alloc(struct hv_engine *e, uint64_t size, void **host_out, uint64_t *hpa_out) {
	if (!e->vm_ref) { memcpy(g_err, e->err, sizeof(g_err)); return HV_ERR; }
	if (!host_out || !hpa_out || size == 0 || (size & HV_PAGE_MASK)) {
		snprintf(e->err, sizeof(e->err), "shared_alloc: size 0x%llx must be a nonzero multiple of %llu",
			(unsigned long long)size, (unsigned long long)HV_PAGE_SIZE);
		return HV_ERR;
	}
	pthread_mutex_lock(&hv_mu);
	void *host = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (host == MAP_FAILED) {
		snprintf(e->err, sizeof(e->err), "shared_alloc: mmap of 0x%llx failed", (unsigned long long)size);
		pthread_mutex_unlock(&hv_mu);
		return HV_ERR;
	}
	uint64_t hpa = next_physical;
	if (hpa + size >= HV_PT_BASE) {
		munmap(host, size);
		snprintf(e->err, sizeof(e->err), "shared_alloc: no stage-2 space for 0x%llx", (unsigned long long)size);
		pthread_mutex_unlock(&hv_mu);
		return HV_ERR;
	}
	next_physical = hpa + size;
	for (uint64_t off = 0; off < size; off += HV_PAGE_SIZE) {
		hv_return_t r = hv_vm_map((char *)host + off, hpa + off, HV_PAGE_SIZE, flags_for(7));
		if (r != HV_SUCCESS) {
			for (uint64_t undo = 0; undo < off; undo += HV_PAGE_SIZE) hv_vm_unmap(hpa + undo, HV_PAGE_SIZE);
			munmap(host, size);
			snprintf(e->err, sizeof(e->err), "shared_alloc: hv_vm_map failed: hv error 0x%x", (unsigned)r);
			pthread_mutex_unlock(&hv_mu);
			return HV_ERR;
		}
	}
	if (g_npages == g_cap) {
		size_t ncap = g_cap ? g_cap * 2 : 256;
		struct hv_shared_page *grown = realloc(g_pages, ncap * sizeof(*g_pages));
		if (!grown) {
			for (uint64_t off = 0; off < size; off += HV_PAGE_SIZE) hv_vm_unmap(hpa + off, HV_PAGE_SIZE);
			munmap(host, size);
			pthread_mutex_unlock(&hv_mu);
			return HV_ERR_NOMEM;
		}
		g_pages = grown;
		g_cap = ncap;
	}
	if (e->nshared == e->sharedcap) {
		size_t ncap = e->sharedcap ? e->sharedcap * 2 : 8;
		uint64_t *grown = realloc(e->shared, ncap * sizeof(*e->shared));
		if (!grown) {
			for (uint64_t off = 0; off < size; off += HV_PAGE_SIZE) hv_vm_unmap(hpa + off, HV_PAGE_SIZE);
			munmap(host, size);
			pthread_mutex_unlock(&hv_mu);
			return HV_ERR_NOMEM;
		}
		e->shared = grown;
		e->sharedcap = ncap;
	}
	e->shared[e->nshared++] = hpa;
	for (uint64_t off = 0; off < size; off += HV_PAGE_SIZE) {
		g_pages[g_npages++] = (struct hv_shared_page){hpa + off, hpa + off, (char *)host + off, 7, 1};
	}
	*host_out = host;
	*hpa_out = hpa;
	pthread_mutex_unlock(&hv_mu);
	return HV_OK;
}

// host_for_shared maps a stage-2 physical address back to the host pointer the
// global page table registered for it, so aliased guest ranges write through to
// the shared buffer instead of a private copy.
static void *host_for_shared(struct hv_engine *e, uint64_t physical) {
	(void)e;
	for (size_t i = 0; i < g_npages; i++) {
		if (g_pages[i].physical == (physical & ~HV_PAGE_MASK)) {
			return (char *)g_pages[i].host + (physical & HV_PAGE_MASK);
		}
	}
	return NULL;
}

// hv_mem_alias_bytes makes guest [addr,addr+size) translate to the physical
// address pa. Two guest ranges given the same physical observe one set of bytes,
// which is real MAP_SHARED. The range owns no host allocation, so unmapping it
// must not release the physical pages; shared_src marks it borrowed.
int hv_mem_alias_bytes(struct hv_engine *e, uint64_t addr, uint64_t pa, uint64_t size, uint32_t prot) {
	if (!e->vm_ref) { memcpy(g_err, e->err, sizeof(g_err)); return HV_ERR; }
	if ((addr | pa | size) & (HV_GUEST_PAGE_SIZE - 1) || size == 0) {
		snprintf(e->err, sizeof(e->err),
			"mem_alias: 0x%llx -> 0x%llx +0x%llx must be nonzero %u-byte aligned",
			(unsigned long long)addr, (unsigned long long)pa,
			(unsigned long long)size, (unsigned)HV_GUEST_PAGE_SIZE);
		return HV_ERR;
	}
	pthread_mutex_lock(&hv_mu);
	int rc = HV_OK;
	// hv_page is keyed on the host page (HV_PAGE_SIZE), because that is the unit
	// page_base/find_page use for guest reads and writes; the per-4KiB stage-1
	// PTEs are what distinguish sub-pages. So alias whole host pages here.
	for (uint64_t off = 0; off < size; off += HV_PAGE_SIZE) {
		uint64_t dst = addr + off;
		if (find_page(e, dst)) {
			snprintf(e->err, sizeof(e->err), "mem_alias: 0x%llx is already mapped", (unsigned long long)dst);
			rc = HV_ERR;
			break;
		}
		if (e->npages == e->cap) {
			size_t ncap = e->cap ? e->cap * 2 : 256;
			struct hv_page *grown = realloc(e->pages, ncap * sizeof(*e->pages));
			if (!grown) { rc = HV_ERR_NOMEM; break; }
			e->pages = grown;
			e->cap = ncap;
		}
		// host points into the shared buffer so guest reads/writes of this range
		// land on the shared bytes. shared_src marks the page borrowed: it owns
		// no allocation, so unmap and teardown must not release the buffer.
		e->pages[e->npages++] = (struct hv_page){dst, pa + off, host_for_shared(e, pa + off),
			prot, dst ? dst : 1};
		// Every 4KiB sub-page of this host page needs its own PTE.
		for (uint64_t sub = 0; sub < HV_PAGE_SIZE; sub += HV_GUEST_PAGE_SIZE) {
			if ((rc = set_pte(e, dst + sub, prot, 0)) != HV_OK) break;
		}
		if (rc != HV_OK) break;
	}
	if (rc != HV_OK) { memcpy(g_err, e->err, sizeof(g_err)); }
	pthread_mutex_unlock(&hv_mu);
	return rc;
}

int hv_mem_unmap(struct hv_engine *e, uint64_t addr, uint64_t size) {
	if (addr & HV_PAGE_MASK || size == 0 || (size & HV_PAGE_MASK)) return HV_ERR;
	pthread_mutex_lock(&hv_mu);
	// Check everything first, so a partially valid request changes nothing.
	for (uint64_t ipa = addr; ipa < addr + size; ipa += HV_PAGE_SIZE) {
		if (!find_page(e, ipa)) {
			pthread_mutex_unlock(&hv_mu);
			snprintf(e->err, sizeof(e->err), "mem_unmap: 0x%llx is not mapped", (unsigned long long)ipa);
			return HV_ERR;
		}
	}
	for (uint64_t ipa = addr; ipa < addr + size; ipa += HV_PAGE_SIZE) {
		for (size_t i = 0; i < e->npages; i++) {
			if (e->pages[i].ipa != ipa) continue;
			// An aliased page borrows its source's physical memory and owns no
			// host allocation, so it must not release the source page: doing so
			// would free memory another live mapping still reads.
			if (e->pages[i].shared_src == 0) {
				release_page(ipa & ~HV_PAGE_MASK);
			}
			e->pages[i] = e->pages[--e->npages];
			break;
		}
	}
	pthread_mutex_unlock(&hv_mu);
	return HV_OK;
}

int hv_mem_protect(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot) {
	if (addr & HV_PAGE_MASK || size == 0 || (size & HV_PAGE_MASK)) return HV_ERR;
	pthread_mutex_lock(&hv_mu);
	for (uint64_t ipa = addr; ipa < addr + size; ipa += HV_PAGE_SIZE) {
		struct hv_page *p = find_page(e, ipa);
		if (!p) {
			pthread_mutex_unlock(&hv_mu);
			snprintf(e->err, sizeof(e->err), "mem_protect: 0x%llx is not mapped", (unsigned long long)ipa);
			return HV_ERR;
		}
		// Stage-2 stays RWX; the per-4KiB stage-1 PTE is authoritative.
		p->prot = prot;
	}
	pthread_mutex_unlock(&hv_mu);
	return HV_OK;
}

static char *page_base(struct hv_engine *e, uint64_t addr) {
	struct hv_page *p = find_page(e, addr & ~HV_PAGE_MASK);
	return p ? (char *)p->host + (addr & HV_PAGE_MASK) : NULL;
}

int hv_mem_write(struct hv_engine *e, uint64_t addr, const void *src, uint64_t n) {
	const char *s = src;
	while (n > 0) {
		uint64_t off = addr & HV_PAGE_MASK;
		uint64_t chunk = HV_PAGE_SIZE - off;
		if (chunk > n) chunk = n;
		char *d = page_base(e, addr);
		if (!d) {
			snprintf(e->err, sizeof(e->err), "mem_write: 0x%llx is not mapped", (unsigned long long)addr);
			return HV_ERR_UNMAPPED;
		}
		memcpy(d, s, chunk);
		addr += chunk;
		s += chunk;
		n -= chunk;
	}
	return HV_OK;
}

int hv_mem_read(struct hv_engine *e, uint64_t addr, void *dst, uint64_t n) {
	char *d = dst;
	while (n > 0) {
		uint64_t off = addr & HV_PAGE_MASK;
		uint64_t chunk = HV_PAGE_SIZE - off;
		if (chunk > n) chunk = n;
		char *s = page_base(e, addr);
		if (!s) {
			// Match the dynarmic shim: an unmapped read yields zeros rather
			// than failing. Guest code (and the Go callbacks in front of it)
			// relies on this, e.g. strlen(NULL) must return 0, not fault.
			memset(d, 0, chunk);
			addr += chunk;
			d += chunk;
			n -= chunk;
			continue;
		}
		memcpy(d, s, chunk);
		addr += chunk;
		d += chunk;
		n -= chunk;
	}
	return HV_OK;
}

// --- registers ---------------------------------------------------------------

// PC reads are reliable in this design: the guest runs at EL0 and interrupts
// land either in the VBAR stub or on an unmapped page. The one case that needs
// care is a stop *inside* the stub, where HV_REG_PC is the vector address and
// ELR_EL1 is the guest address actually being returned to. unidbg's
// reg_read_pc64 does exactly this.

static uint64_t read_pc(struct hv_engine *e) {
	uint64_t pc = 0;
	if (hv_vcpu_get_reg(e->vcpu, HV_REG_PC, &pc) != HV_SUCCESS) return 0;
	if (pc >= HV_VBAR_EL1 && pc < HV_VBAR_EL1 + HV_VBAR_SIZE) {
		uint64_t elr = 0;
		if (hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_ELR_EL1, &elr) == HV_SUCCESS) return elr;
	}
	return pc;
}

static int reg_fail(struct hv_engine *e, int rc) {
	if (e->err[0]) { memcpy(g_err, e->err, sizeof(g_err)); }
	return rc;
}

int hv_reg_read(struct hv_engine *e, int regid, uint64_t *val) {
	if (!e->have_vcpu) return HV_ERR_REG;
	if (!pthread_equal(e->owner, pthread_self())) {
		snprintf(e->err, sizeof(e->err),
			"reg_read: thread %p != vcpu owner %p", (void*)pthread_self(), (void*)e->owner);
		return reg_fail(e, HV_ERR_REG);
	}
	if (regid >= HVSHIM_REG_X0 && regid <= 30) {
		return hv_vcpu_get_reg(e->vcpu, (hv_reg_t)(HV_REG_X0 + regid), val) == HV_SUCCESS ? HV_OK : HV_ERR_REG;
	}
	switch (regid) {
	case HVSHIM_REG_LR:
		return hv_vcpu_get_reg(e->vcpu, HV_REG_X30, val) == HV_SUCCESS ? HV_OK : HV_ERR_REG;
	case HVSHIM_REG_SP:
		*val = e->sp;
		return HV_OK;
	case HVSHIM_REG_PC:
		*val = read_pc(e);
		return HV_OK;
	case HVSHIM_REG_NZCV: {
		// The caller restores this into CPSR, so hand back the full SPSR_EL1
		// the guest was interrupted with, not just the condition flags.
		uint64_t spsr = 0;
		if (hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, &spsr) != HV_SUCCESS) return HV_ERR_REG;
		*val = spsr;
		return HV_OK;
	}
	case HVSHIM_REG_TPIDR_EL0:
		*val = e->tpidr;
		return HV_OK;
	case HVSHIM_REG_CPSR:
		return hv_vcpu_get_reg(e->vcpu, HV_REG_CPSR, val) == HV_SUCCESS ? HV_OK : HV_ERR_REG;
	default:
		snprintf(e->err, sizeof(e->err), "reg_read: unsupported register id %d", regid);
		return reg_fail(e, HV_ERR_REG);
	}
}

int hv_reg_write(struct hv_engine *e, int regid, uint64_t val) {
	e->err[0] = 0;
	if (!e->have_vcpu) return HV_ERR_REG;
	// Hypervisor.framework requires hv_vcpu_* on the thread that created the
	// vCPU; any other thread is rejected with HV_BAD_ARGUMENT (0xfae94003).
	if (!pthread_equal(e->owner, pthread_self())) {
		snprintf(e->err, sizeof(e->err),
			"reg_write: thread %p != vcpu owner %p", (void*)pthread_self(), (void*)e->owner);
		return reg_fail(e, HV_ERR_REG);
	}
	if (regid >= HVSHIM_REG_X0 && regid <= 30) {
		hv_return_t r = hv_vcpu_set_reg(e->vcpu, (hv_reg_t)(HV_REG_X0 + regid), val);
		if (r != HV_SUCCESS) {
			snprintf(e->err, sizeof(e->err), "reg_write: x%d=0x%llx: hv error 0x%x",
				regid, (unsigned long long)val, (unsigned)r);
			return reg_fail(e, HV_ERR_REG);
		}
		return HV_OK;
	}
	switch (regid) {
	case HVSHIM_REG_LR: {
		hv_return_t r = hv_vcpu_set_reg(e->vcpu, HV_REG_X30, val);
		if (r != HV_SUCCESS) { snprintf(e->err, sizeof(e->err), "reg_write/LR: hv error 0x%x", (unsigned)r); return reg_fail(e, HV_ERR_REG); }
		return HV_OK;
	}
	case HVSHIM_REG_SP:
		e->sp = val;
		return HV_OK;
	case HVSHIM_REG_PC: {
		hv_return_t r = hv_vcpu_set_reg(e->vcpu, HV_REG_PC, val);
		if (r != HV_SUCCESS) return HV_ERR_REG;
		return HV_OK;
	}

	case HVSHIM_REG_NZCV:
		// The caller passes back whatever RegRead(NZCV) returned, which is a
		// full SPSR_EL1. Only SPSR_EL1 carries the saved PSTATE across the
		// exception return, so writing CPSR here would lose it.
		{
			hv_return_t r = hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, val);
			if (r != HV_SUCCESS) { snprintf(e->err, sizeof(e->err), "reg_write/NZCV: SPSR_EL1 hv error 0x%x", (unsigned)r); return reg_fail(e, HV_ERR_REG); }
			r = hv_vcpu_set_reg(e->vcpu, HV_REG_CPSR, val);
			if (r != HV_SUCCESS) { snprintf(e->err, sizeof(e->err), "reg_write/NZCV: CPSR hv error 0x%x", (unsigned)r); return reg_fail(e, HV_ERR_REG); }
			return HV_OK;
		}
	case HVSHIM_REG_TPIDR_EL0:
		e->tpidr = val;
		return HV_OK;
	case HVSHIM_REG_CPSR: {
		hv_return_t r = hv_vcpu_set_reg(e->vcpu, HV_REG_CPSR, val);
		if (r != HV_SUCCESS) { snprintf(e->err, sizeof(e->err), "reg_write/CPSR: hv error 0x%x", (unsigned)r); return reg_fail(e, HV_ERR_REG); }
		return HV_OK;
	}
	default:
		snprintf(e->err, sizeof(e->err), "reg_write/unsupported id %d", regid);
		return reg_fail(e, HV_ERR_REG);
	}
}

int hv_read_gpregs(struct hv_engine *e, uint64_t *out) {
	for (int i = 0; i <= 30; i++) {
		if (hv_vcpu_get_reg(e->vcpu, (hv_reg_t)(HV_REG_X0 + i), &out[i]) != HV_SUCCESS) return HV_ERR_REG;
	}
	out[31] = e->sp;
	out[32] = read_pc(e);
	uint64_t spsr = 0;
	if (hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, &spsr) != HV_SUCCESS) return HV_ERR_REG;
	out[33] = spsr;
	return HV_OK;
}

// --- run loop ----------------------------------------------------------------

// A trapped MRS of CNTPCT_EL0/CNTVCT_EL0. These read natively on this OS, so
// this only covers a guest that traps them; returning 0 and skipping the
// instruction matches unidbg's handleSystemRegisterTrap.
static int handle_sysreg(struct hv_engine *e, uint64_t esr, uint64_t elr, uint64_t *resume) {
	int is_read = esr & 1;
	int crm = (esr >> 1) & 0xf;
	int rt = (esr >> 5) & 0x1f;
	int crn = (esr >> 10) & 0xf;
	int op1 = (esr >> 14) & 0x7;
	int op2 = (esr >> 17) & 0x7;
	int op0 = (esr >> 20) & 0x3;
	if (is_read && crm == 0 && crn == 14 && op1 == 3 && op0 == 3 && (op2 == 1 || op2 == 2)) {
		if (rt < 31) hv_vcpu_set_reg(e->vcpu, (hv_reg_t)(HV_REG_X0 + rt), 0);
		*resume = elr + 4;
		return HV_OK;
	}
	set_err("unhandled system register trap: read=%d op0=%d op1=%d crn=%d crm=%d op2=%d at 0x%llx",
		is_read, op0, op1, crn, crm, op2, (unsigned long long)elr);
	return HV_ERR_RUN;
}

int hv_emu_start(struct hv_engine *e, uint64_t begin, uint64_t until) {
	e->stop = 0;
	if (!e->have_vcpu) {
		// hv_new recorded why (no control-field API, hv_vm_create failure, ...).
		memcpy(g_err, e->err, sizeof(g_err));
		return HV_ERR_RUN;
	}
	g_err[0] = 0;

	if (install_vector(e) != HV_OK) {
		memcpy(g_err, e->err, sizeof(g_err));
		return HV_ERR_RUN;
	}
	if (enable_stage1_control(e) != HV_OK) {
		memcpy(g_err, e->err, sizeof(g_err));
		return HV_ERR_RUN;
	}

	uint64_t raw_pc = 0, pstate = 0;
	hv_vcpu_get_reg(e->vcpu, HV_REG_PC, &raw_pc);
	hv_vcpu_get_reg(e->vcpu, HV_REG_CPSR, &pstate);
	if (raw_pc >= HV_VBAR_EL1 && raw_pc < HV_VBAR_EL1 + HV_VBAR_SIZE)
		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, &pstate);
	hv_return_t r = hv_vcpu_set_reg(e->vcpu, HV_REG_CPSR, (pstate & 0xf0000000ull) | HV_CPSR_EL0T);
	if (r != HV_SUCCESS) {
		set_err("set CPSR: hv error 0x%x", (unsigned)r);
		return HV_ERR_RUN;
	}
	if (hv_reg_write(e, HVSHIM_REG_PC, begin) != HV_OK) {
		set_err("set PC=0x%llx failed", (unsigned long long)begin);
		return HV_ERR_RUN;
	}

	// Only one vCPU may be active on the VM at a time. The lock is dropped
	// around the Go callback so the callback may map memory or touch another
	// engine without deadlocking.
	pthread_mutex_lock(&hv_mu);
	e->running = 1;
	e->run_thread = pthread_self();
	int rc = HV_OK;
	for (;;) {
		// SP_EL0/CPACR_EL1/TPIDR_EL0/TPIDRRO_EL0 are not part of the saved
		// context on macOS 15+, so they are re-applied before every run.
		// Retain stage-1 translation across framework context switches.
		if (enable_stage1_control(e) != HV_OK) { memcpy(g_err, e->err, sizeof(g_err)); rc = HV_ERR_RUN; break; }
		if (write_vector_locked(e) != HV_OK) { rc = HV_ERR_RUN; break; }
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_VBAR_EL1, HV_VBAR_EL1);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SP_EL0, e->sp);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_CPACR_EL1, e->cpacr);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_TPIDR_EL0, e->tpidr);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_TPIDRRO_EL0, e->tpidrro);

		if (e->pt_dirty) {
			uint64_t pc = 0, cpsr = 0;
			hv_vcpu_get_reg(e->vcpu, HV_REG_PC, &pc);
			hv_vcpu_get_reg(e->vcpu, HV_REG_CPSR, &cpsr);
			if ((cpsr & 15) == 0) {
				hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_ELR_EL1, pc);
				hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, cpsr);
			}
			hv_vcpu_set_reg(e->vcpu, HV_REG_CPSR, 0x3c5);
			hv_vcpu_set_reg(e->vcpu, HV_REG_PC, HV_VBAR_EL1 + HV_TLB_STUB);
			e->pt_dirty = 0;
		}
		e->in_run_call = 1;
		hv_return_t run = hv_vcpu_run(e->vcpu);
		e->in_run_call = 0;

		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_SP_EL0, &e->sp);
		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_TPIDR_EL0, &e->tpidr);
		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_TPIDRRO_EL0, &e->tpidrro);

		if (run != HV_SUCCESS) {
			set_err("hv_vcpu_run: hv error 0x%x", (unsigned)run);
			rc = HV_ERR_RUN;
			break;
		}
		if (e->exit->reason != HV_EXIT_REASON_EXCEPTION) {
		}
		if (e->exit->reason == HV_EXIT_REASON_CANCELED || e->stop) break;

		// The caller asked to run until the guest's PC reaches `until` (the
		// sentinel for a top-level call, or a thread-slice boundary). Check it
		// at every exit: the guest can reach it without taking any exception,
		// by simply running off the end of the code it was asked to execute.
		if (until != 0 && read_pc(e) == until) break;

		if (e->exit->reason != HV_EXIT_REASON_EXCEPTION) {
			set_err("unexpected VM exit reason %d", (int)e->exit->reason);
			rc = HV_ERR_RUN;
			break;
		}

		// The syndrome in the exit struct is the primary source, as in unidbg's
		// handle_exception. ESR_EL1 is read separately because for an HVC it is
		// the one that still holds the guest's original SVC syndrome.
		uint64_t syndrome = e->exit->exception.syndrome;
		int ec = (int)((syndrome >> 26) & 0x3f);
		uint64_t esr_el1 = 0, elr = 0, far = 0;
		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_ESR_EL1, &esr_el1);
		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_ELR_EL1, &elr);
		hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_FAR_EL1, &far);

		if (ec == EC_AA64_HVC) {
			// A guest exception reached the VBAR stub, which issued hvc #0.
			// ELR_EL1 already points past the instruction the guest trapped on
			// (past the svc for a syscall), which is where eret will resume.
			//
			// EC=0 is an unknown-instruction exception, not a syscall.
			if (((esr_el1 >> 26) & 0x3f) != EC_AA64_SVC) {
				set_err("guest fault: esr=0x%llx pc=0x%llx va=0x%llx", (unsigned long long)esr_el1, (unsigned long long)elr, (unsigned long long)far);
				rc = HV_ERR_RUN;
				break;
			}
			uint32_t swi = (uint32_t)(esr_el1 & 0xffff);
			pthread_mutex_unlock(&hv_mu);
			if (e->cbid) goHvIntrHook(e->cbid, swi);
			pthread_mutex_lock(&hv_mu);
			if (e->stop) break;
			continue;
		}

		if (ec == EC_SYSTEMREGISTER) {
			uint64_t resume = elr;
			if (handle_sysreg(e, esr_el1 ? esr_el1 : syndrome, elr, &resume) != HV_OK) {
				rc = HV_ERR_RUN;
				break;
			}
			hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_ELR_EL1, resume);
			continue;
		}


		// Anything else is a fault the guest is not allowed to take. Report it
		// with everything needed to find the instruction.
		{
			uint64_t pc = read_pc(e);
			uint32_t insn = 0;
			int have_insn = hv_mem_read(e, pc, &insn, 4) == HV_OK;
			uint64_t hcr_now = 0;
			resolve_control_field_api();
			if (hv_get_control_field) hv_get_control_field(e->vcpu, HV_CONTROL_FIELD_HCR_EL2, &hcr_now);
			set_err("guest fault ec=0x%x syndrome=0x%llx va=0x%llx pa=0x%llx dfsc=0x%llx wnr=%llu esr_el1=0x%llx far=0x%llx elr=0x%llx pc=0x%llx insn=0x%08x hcr=0x%llx",
				ec, (unsigned long long)syndrome,
				(unsigned long long)e->exit->exception.virtual_address,
				(unsigned long long)e->exit->exception.physical_address,
				(unsigned long long)(syndrome & 0x3f),
				(unsigned long long)((syndrome >> 6) & 1),
				(unsigned long long)esr_el1, (unsigned long long)far,
				(unsigned long long)elr,
				(unsigned long long)pc, have_insn ? insn : 0,
				(unsigned long long)hcr_now);
			rc = HV_ERR_RUN;
			break;
		}
	}
	e->running = 0;
	pthread_mutex_unlock(&hv_mu);

	// Reaching `until` is a normal stop; so is an explicit stop request.
	if (rc == HV_OK) {
		if (e->stop || e->exit->reason == HV_EXIT_REASON_CANCELED) return HV_OK;
		if (until == 0 || read_pc(e) == until) return HV_OK;
		// Stopped somewhere other than the requested end without a fault:
		// report it rather than silently returning.
		set_err("guest stopped at 0x%llx, expected 0x%llx",
			(unsigned long long)read_pc(e), (unsigned long long)until);
		return HV_ERR_RUN;
	}
	memcpy(e->err, g_err, sizeof(e->err));
	return rc;
}

int hv_emu_stop(struct hv_engine *e) {
	// Callback-time stop only marks the current run. The vCPU has already
	// exited; requesting another exit would cancel the next run.
	e->stop = 1;
	return HV_OK;
}

void hv_flush_cache(struct hv_engine *e) { (void)e; }

// --- register-file snapshots -------------------------------------------------
//
// The cooperative scheduler suspends and resumes guest threads, so the whole
// general-purpose file plus the SIMD registers is snapshotted. The four
// registers that are not part of the vCPU context (SP_EL0, CPACR_EL1,
// TPIDR_EL0, TPIDRRO_EL0) travel alongside it in the same struct, exactly as
// unidbg's context_save/context_restore do.
struct hv_context {
	uint64_t gpr[34];
	uint64_t pc, cpsr, elr, spsr, fpcr, fpsr;
	uint64_t tpidr;
	uint64_t sp, cpacr, tpidrro;
	hv_simd_fp_uchar16_t vec[32];
};

void *hv_context_alloc(void) { return calloc(1, sizeof(struct hv_context)); }
void hv_context_free(void *ctx) { free(ctx); }

int hv_context_save(struct hv_engine *e, void *ctx) {
	struct hv_context *c = ctx;
	if (hv_read_gpregs(e, c->gpr) != HV_OK) return HV_ERR;
	if (hv_vcpu_get_reg(e->vcpu, HV_REG_PC, &c->pc) != HV_SUCCESS ||
	    hv_vcpu_get_reg(e->vcpu, HV_REG_CPSR, &c->cpsr) != HV_SUCCESS ||
	    hv_vcpu_get_reg(e->vcpu, HV_REG_FPCR, &c->fpcr) != HV_SUCCESS ||
	    hv_vcpu_get_reg(e->vcpu, HV_REG_FPSR, &c->fpsr) != HV_SUCCESS ||
	    hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_ELR_EL1, &c->elr) != HV_SUCCESS ||
	    hv_vcpu_get_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, &c->spsr) != HV_SUCCESS) return HV_ERR;
	c->tpidr = e->tpidr;
	c->sp = e->sp;
	c->cpacr = e->cpacr;
	c->tpidrro = e->tpidrro;
	for (int i = 0; i < 32; i++) {
		if (hv_vcpu_get_simd_fp_reg(e->vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + i), &c->vec[i]) != HV_SUCCESS) return HV_ERR;
	}
	return HV_OK;
}

int hv_context_restore(struct hv_engine *e, void *ctx) {
	struct hv_context *c = ctx;
	// Match unidbg's register snapshot: physical PC/PSTATE and the exception
	// return frame are distinct state and must be restored together.
	for (int i = 0; i <= 30; i++)
		if (hv_vcpu_set_reg(e->vcpu, (hv_reg_t)(HV_REG_X0 + i), c->gpr[i]) != HV_SUCCESS) return HV_ERR;
	if (hv_vcpu_set_reg(e->vcpu, HV_REG_PC, c->pc) != HV_SUCCESS ||
	    hv_vcpu_set_reg(e->vcpu, HV_REG_CPSR, c->cpsr) != HV_SUCCESS ||
	    hv_vcpu_set_reg(e->vcpu, HV_REG_FPCR, c->fpcr) != HV_SUCCESS ||
	    hv_vcpu_set_reg(e->vcpu, HV_REG_FPSR, c->fpsr) != HV_SUCCESS ||
	    hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_ELR_EL1, c->elr) != HV_SUCCESS ||
	    hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SPSR_EL1, c->spsr) != HV_SUCCESS) return HV_ERR;
	e->sp = c->sp;
	e->tpidr = c->tpidr;
	e->cpacr = c->cpacr;
	e->tpidrro = c->tpidrro;
	for (int i = 0; i < 32; i++) {
		if (hv_vcpu_set_simd_fp_reg(e->vcpu, (hv_simd_fp_reg_t)(HV_SIMD_FP_REG_Q0 + i), c->vec[i]) != HV_SUCCESS) return HV_ERR;
	}
	return HV_OK;
}

void hv_set_intr_cb(struct hv_engine *e, uint64_t cbid) { e->cbid = cbid; }
