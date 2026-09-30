//go:build hypervisor && darwin && arm64

// hv_shim: macOS arm64 Hypervisor.framework backend, ported from unidbg's
// backend/hypervisor (see docs/gsign/evidence/hypervisor-unidbg-design.md).
//
// Layout of the guest address space this shim requires:
//
//   0xf0000000  VBAR_EL1 vector page (see install_vector)
//   ...         everything else the guest maps, plus the Go allocator's
//               regions: code/stubs/stack/tls/heap. All of it must fit in the
//               default 36-bit IPA space, because hv_vm_create is called with
//               the default config exactly like unidbg does.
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
#define HV_VBAR_SIZE 0x800ULL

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

// HCR_EL2.DC. Clearing this leaves guest memory Device, which makes every
// exclusive-monitor instruction fault with DFSC 0x35.
#define HCR_EL2_DC (1ull << 12)

// SCTLR_EL1 with the stage-1 MMU OFF (bit0 M clear), C and I set. unidbg uses
// exactly this value.
#define HV_SCTLR_EL1_MMU_OFF 0x4c5d864ull

// One guest page. `ipa` is the guest physical address, `host` the host
// allocation the VM maps it to, `prot` the emu.Prot* bits it was mapped with.
struct hv_page {
	uint64_t ipa;
	void *host;
	uint32_t prot;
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
	uint64_t ipa;
	void *host;
	uint32_t prot;
	int refs;
};

static struct hv_shared_page *g_pages;
static size_t g_npages, g_cap;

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
		hv_vm_unmap(ipa, HV_PAGE_SIZE);
		munmap(g_pages[i].host, HV_PAGE_SIZE);
		g_pages[i] = g_pages[--g_npages];
		return;
	}
}

// --- HCR_EL2.DC --------------------------------------------------------------
//
// The guest runs with the stage-1 MMU off and relies on HCR_EL2.DC=1 to make
// memory Normal. With DC clear, guest memory stays Device, and then every
// exclusive-monitor instruction faults with DFSC 0x35 and does nothing. That is
// the single most important line in this file.
//
// The framework exports _hv_vcpu_get/set_control_field, indexed by field number
// (0 is HCR_EL2). unidbg prefers those and falls back to writing a private
// field inside the framework's own Hv::Vcpu object, located through the _vcpus
// symbol. Only the exported path is implemented here: it resolves on this
// machine and it keeps us out of framework-private memory layouts, which move
// between OS releases (unidbg aborts outright on macOS 27 without the symbols
// for exactly that reason).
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

// Returns HV_OK when HCR_EL2.DC is known to be set.
static int set_hcr_el2_dc(struct hv_engine *e) {
	resolve_control_field_api();
	if (!hv_get_control_field || !hv_set_control_field) {
		// Without the control-field API the only way to reach HCR_EL2 is a
		// private offset inside Hv::Vcpu, which is version specific. Refuse
		// rather than run with Device memory, where the guest would fault on
		// its very first lock.
		snprintf(e->err, sizeof(e->err),
			"Hypervisor.framework does not export _hv_vcpu_get/set_control_field "
			"(get=%p set=%p); cannot set HCR_EL2.DC and exclusive accesses would fault",
			(void *)hv_get_control_field, (void *)hv_set_control_field);
		return HV_ERR;
	}
	uint64_t hcr = 0;
	hv_return_t r = hv_get_control_field(e->vcpu, HV_CONTROL_FIELD_HCR_EL2, &hcr);
	if (r != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "hv_vcpu_get_control_field(HCR_EL2): hv error 0x%x", (unsigned)r);
		return HV_ERR;
	}
	if (hcr & HCR_EL2_DC) return HV_OK; // already set on this vCPU
	r = hv_set_control_field(e->vcpu, HV_CONTROL_FIELD_HCR_EL2, hcr | HCR_EL2_DC);
	if (r != HV_SUCCESS) {
		snprintf(e->err, sizeof(e->err), "hv_vcpu_set_control_field(HCR_EL2.DC): hv error 0x%x", (unsigned)r);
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
	int rc = write_vector_locked(e);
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

	// One-time vCPU setup, mirroring unidbg's get_hypervisor_cpu().
	hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SCTLR_EL1, HV_SCTLR_EL1_MMU_OFF);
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

void hv_free(struct hv_engine *e) {
	if (!e) return;
	if (e->have_vcpu) {
		if (pthread_equal(e->owner, pthread_self())) {
			pthread_mutex_lock(&hv_mu);
			for (size_t i = 0; i < e->npages; i++) release_page(e->pages[i].ipa);
			e->npages = 0;
			pthread_mutex_unlock(&hv_mu);
		}
		hv_vcpu_destroy(e->vcpu);
		e->have_vcpu = 0;
	}
	free(e->pages);
	pthread_mutex_lock(&vm_mu);
	if (e->vm_ref) {
		e->vm_ref = 0;
		if (--vm_refs == 0) hv_vm_destroy();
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
		struct hv_shared_page *gp = global_page(ipa);
		if (gp) {
			// Another engine already mapped this IPA. One VM means one
			// IPA -> host page, so reuse it: mapping again would give the CPU
			// a different page than the one the other engine writes.
			host = gp->host;
			gp->refs++;
		} else {
			host = mmap(NULL, HV_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
			if (host == MAP_FAILED) {
				snprintf(e->err, sizeof(e->err), "mmap(%llu) for ipa 0x%llx failed: %s",
					(unsigned long long)HV_PAGE_SIZE, (unsigned long long)ipa, strerror(errno));
				return HV_ERR_NOMEM;
			}
			hv_return_t r = hv_vm_map(host, ipa, HV_PAGE_SIZE, flags_for(prot));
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
					hv_vm_unmap(ipa, HV_PAGE_SIZE);
					munmap(host, HV_PAGE_SIZE);
					return HV_ERR_NOMEM;
				}
				g_pages = np;
				g_cap = nc;
			}
			g_pages[g_npages++] = (struct hv_shared_page){ipa, host, prot, 1};
		}
		if (e->npages == e->cap) {
			size_t ncap = e->cap ? e->cap * 2 : 256;
			struct hv_page *np = realloc(e->pages, ncap * sizeof(*np));
			if (!np) return HV_ERR_NOMEM;
			e->pages = np;
			e->cap = ncap;
		}
		e->pages[e->npages++] = (struct hv_page){ipa, host, prot};
	}
	return HV_OK;
}

int hv_mem_map(struct hv_engine *e, uint64_t addr, uint64_t size, uint32_t prot) {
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
			release_page(ipa);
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
		// The VM mapping is process wide and may be shared, so widen rather than
		// replace: any engine that asked for more permission keeps it.
		struct hv_shared_page *gp = global_page(ipa);
		uint32_t merged = p->prot | prot | (gp ? gp->prot : 0);
		hv_return_t r = hv_vm_protect(ipa, HV_PAGE_SIZE, flags_for(merged));
		if (r != HV_SUCCESS) {
			pthread_mutex_unlock(&hv_mu);
			snprintf(e->err, sizeof(e->err), "hv_vm_protect(0x%llx): hv error 0x%x", (unsigned long long)ipa, (unsigned)r);
			return HV_ERR;
		}
		p->prot = merged;
		if (gp) gp->prot = merged;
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

// Data aborts for unmapped pages are not fatal here, because the dynarmic
// backend this must stay behaviourally compatible with never faults on guest
// data: its read() returns zeros for an unmapped page and its write() creates
// the page on demand. Hypervisor.framework enforces stage-2 tables for real, so
// the equivalent is to materialise a zero-filled page when the guest touches one
// and let the faulting instruction simply re-execute.
//
// Instruction fetches are deliberately NOT handled this way. dynarmic's
// MemoryReadCode returns nullopt for an unmapped page, which raises a
// NoExecuteFault: the run stops and the address is reported as a bad jump. If a
// fetch were materialised instead, the guest would execute a page of zeros
// (udf #0) and wander off, which is exactly what made the sign path diverge.
//
// Only translation faults are treated this way. A permission fault (the guest
// genuinely lacks the right to access a page it did map) still surfaces, so a
// real bug is not hidden.
static int materialise_data_page(struct hv_engine *e, uint64_t va) {
	uint64_t ipa = va & ~HV_PAGE_MASK;
	if (find_page(e, ipa)) return -1; // already mapped: a permission fault, not a miss
	// No address is excluded here. The dynarmic backend allocates a page for
	// any address a write touches, including 0 (page(va, true) is reached with
	// va == 0 and succeeds), and guest code demonstrably relies on that: the
	// sign path stores through a null pointer and keeps going. Rejecting low
	// addresses would fault where dynarmic silently succeeds.
	//
	// map_locked, not hv_mem_map: the caller is hv_emu_start, which holds hv_mu.
	return map_locked(e, ipa, HV_PAGE_SIZE, 1u | 2u); // read | write
}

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
	if (set_hcr_el2_dc(e) != HV_OK) {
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
		// HCR_EL2.DC is re-asserted before every run for the same reason
		// SP/CPACR/TPIDR are: it is vCPU-wide state that does not survive
		// everything the host does to the vCPU, and without it guest memory is
		// Device and every exclusive access faults with DFSC 0x35.
		set_hcr_el2_dc(e);
		if (write_vector_locked(e) != HV_OK) { rc = HV_ERR_RUN; break; }
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_VBAR_EL1, HV_VBAR_EL1);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_SP_EL0, e->sp);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_CPACR_EL1, e->cpacr);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_TPIDR_EL0, e->tpidr);
		hv_vcpu_set_sys_reg(e->vcpu, HV_SYS_REG_TPIDRRO_EL0, e->tpidrro);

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
				set_err("non-SVC guest exception: esr=0x%llx elr=0x%llx", (unsigned long long)esr_el1, (unsigned long long)elr);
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

		// A data translation fault is materialised and the instruction
		// retried, which is what keeps this backend compatible with dynarmic's
		// data memory model. DFSC 0x4..0x7 are translation faults at levels
		// 0..3. An *instruction* fetch is left to fall through to the fault
		// report, because dynarmic stops the run on a code fetch to an unmapped
		// page (MemoryReadCode -> nullopt -> NoExecuteFault) rather than
		// executing the zeros a materialised page would contain.
		if (ec == EC_DATAABORT && (syndrome & 0x3c) == 0x04) {
			uint64_t va = e->exit->exception.virtual_address;
			if (materialise_data_page(e, va) == 0) continue;
			// A sparse read outside the VM's supported IPA range still follows
			// the backend zero-fill contract. Decode only integer LDR register
			// offset (no writeback), and require a valid matching syndrome.
			uint64_t fault_pc = 0;
			uint32_t opcode = 0;
			hv_vcpu_get_reg(e->vcpu, HV_REG_PC, &fault_pc);
			hv_mem_read(e, fault_pc, &opcode, sizeof(opcode));
			if ((syndrome & (1ull << 24)) && !(syndrome & (1ull << 6)) &&
			    (opcode & 0x3fe00c00u) == 0x38600800u &&
			    ((opcode >> 30) & 3) == ((syndrome >> 22) & 3) &&
			    (opcode & 31) == ((syndrome >> 16) & 31)) {
				uint64_t value = 0;
				unsigned width = 1u << ((opcode >> 30) & 3);
				if (hv_mem_read(e, va, &value, width) == HV_OK &&
				    ((opcode & 31) == 31 || hv_vcpu_set_reg(e->vcpu,
				      (hv_reg_t)(HV_REG_X0 + (opcode & 31)), value) == HV_SUCCESS) &&
				    hv_vcpu_set_reg(e->vcpu, HV_REG_PC, fault_pc + 4) == HV_SUCCESS) continue;
			}
			uint64_t x9 = 0, x11 = 0, rawpc = 0;
			hv_vcpu_get_reg(e->vcpu, HV_REG_X9, &x9);
			hv_vcpu_get_reg(e->vcpu, HV_REG_X11, &x11);
			hv_vcpu_get_reg(e->vcpu, HV_REG_PC, &rawpc);
			set_err("data mapping failed: pc=0x%llx va=0x%llx x9=0x%llx x11=0x%llx detail=%s", (unsigned long long)rawpc, (unsigned long long)va, (unsigned long long)x9, (unsigned long long)x11, e->err);
			rc = HV_ERR_RUN;
			break;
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
