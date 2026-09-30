//go:build kvm && linux && arm64

#define _GNU_SOURCE
#include "kvm_shim.h"
#include <linux/kvm.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#define PAGE 4096ULL
#define ARENA (2ULL*1024*1024)
#define PRIVATE 0xff00000000ULL
#define POOL (16ULL*1024*1024)
#define VECTOR (PRIVATE + PAGE)
#define TRAMP (PRIVATE + 2*PAGE)
#define DOORBELL (PRIVATE + POOL)
#define CORE(x) (KVM_REG_ARM64|KVM_REG_SIZE_U64|KVM_REG_ARM_CORE|KVM_REG_ARM_CORE_REG(x))
#define SYS(a,b,c,d,e) ARM64_SYS_REG(a,b,c,d,e)
#define TPIDR SYS(3,3,13,0,2)
#define TPIDRRO SYS(3,3,13,0,3)
#define ESR SYS(3,0,5,2,0)
#define FAR SYS(3,0,6,0,0)
#define EL0_PSTATE 0x3c0ULL
struct arena { uint64_t base; unsigned char *host; uint8_t prot[512]; uint8_t present[512]; struct arena *next; };
struct gkvm_engine {
    int dev, vm, cpu, slots, next_slot;
    struct kvm_run *run; size_t run_size;
    unsigned char *pool; size_t used;
    struct arena *arenas;
    pthread_mutex_t lock;
    pthread_t runner;
    int running, pending, dirty, broken;
    atomic_int stop;
    uint64_t cbid;
};
struct context {
    struct gkvm_engine *owner;
    uint64_t x[31], sp, pc, pstate, sp1, elr, spsr[5], tpidr, tpidrro, esr, far;
    __uint128_t q[32]; uint32_t fpsr, fpcr;
    struct kvm_vcpu_events events;
    int valid;
};
static _Thread_local char error_text[512];
static pthread_once_t signal_once = PTHREAD_ONCE_INIT;
static int kick_signal, signal_error;
static int fail(int code, const char *fmt, ...) {
    va_list ap; va_start(ap,fmt); vsnprintf(error_text,sizeof(error_text),fmt,ap); va_end(ap); return code;
}
const char *gkvm_last_error(void) { return error_text; }
uint64_t gkvm_thread_id(void) { return (uint64_t)syscall(SYS_gettid); }
int gkvm_stop_signal(void) { return SIGRTMIN+6; }
static void install_signal(void) {
    /* Go owns this signal through os/signal.Notify. Never replace Go's signal
     * trampoline; KVM_RUN returns EINTR (not ERESTARTSYS), so SA_RESTART does
     * not restart the ioctl. Notify also prevents an otherwise fatal realtime
     * signal when a kick races the return from KVM_RUN. */
    kick_signal = gkvm_stop_signal();
    struct sigaction old;
    if (kick_signal > SIGRTMAX || sigaction(kick_signal,NULL,&old) ||
        old.sa_handler==SIG_DFL || old.sa_handler==SIG_IGN) signal_error=1;
}
static int one(struct gkvm_engine *e, uint64_t id, void *p, int write) {
    struct kvm_one_reg r = { .id=id, .addr=(uintptr_t)p };
    if (ioctl(e->cpu,write?KVM_SET_ONE_REG:KVM_GET_ONE_REG,&r)<0)
        return fail(GKVM_ERR_REG,"KVM %s register 0x%llx: %s",write?"set":"get",(unsigned long long)id,strerror(errno));
    return 0;
}
static int put(struct gkvm_engine *e,uint64_t id,uint64_t val) { return one(e,id,&val,1); }
/* KVM completes a pending MMIO before checking immediate_exit. Never overwrite
 * architectural state before this completion: it advances the trapped STR PC.
 * EINTR here is required; unexpected entry is fatal rather than replayed. */
static int complete(struct gkvm_engine *e) {
    if(e->broken) return fail(GKVM_ERR_RUN,"KVM engine is unusable after a failed state transition");
    if(!e->pending) return 0;
    __atomic_store_n(&e->run->immediate_exit,1,__ATOMIC_RELEASE);
    int r=ioctl(e->cpu,KVM_RUN,0), saved=errno;
    if (r!=-1 || saved!=EINTR) { e->broken=1; return fail(GKVM_ERR_RUN,"pending MMIO completion failed: result=%d errno=%d",r,saved); }
    e->pending=0;
    return 0;
}
static int snapshot(struct gkvm_engine *e,struct context *c,int write) {
#define TRANS(id,p) do { if(one(e,(id),(p),write)) return GKVM_ERR_REG; } while(0)
    for(int i=0;i<31;i++) TRANS(CORE(regs.regs[0])+2*i,&c->x[i]);
    TRANS(CORE(regs.sp),&c->sp); TRANS(CORE(regs.pc),&c->pc); TRANS(CORE(regs.pstate),&c->pstate);
    TRANS(CORE(sp_el1),&c->sp1); TRANS(CORE(elr_el1),&c->elr);
    /* Only SPSR_EL1 is exposed for a 64-bit EL1 vCPU; the other array members
     * are AArch32 banked registers and KVM may reject their IDs. */
    TRANS(CORE(spsr[0]),&c->spsr[0]);
    TRANS(TPIDR,&c->tpidr); TRANS(TPIDRRO,&c->tpidrro); TRANS(ESR,&c->esr); TRANS(FAR,&c->far);
    for(int i=0;i<32;i++) TRANS(KVM_REG_ARM64|KVM_REG_SIZE_U128|KVM_REG_ARM_CORE|(KVM_REG_ARM_CORE_REG(fp_regs.vregs[0])+4*i),&c->q[i]);
    TRANS(KVM_REG_ARM64|KVM_REG_SIZE_U32|KVM_REG_ARM_CORE|KVM_REG_ARM_CORE_REG(fp_regs.fpsr),&c->fpsr);
    TRANS(KVM_REG_ARM64|KVM_REG_SIZE_U32|KVM_REG_ARM_CORE|KVM_REG_ARM_CORE_REG(fp_regs.fpcr),&c->fpcr);
    if(ioctl(e->cpu,write?KVM_SET_VCPU_EVENTS:KVM_GET_VCPU_EVENTS,&c->events)<0) return fail(GKVM_ERR,"KVM vCPU events: %s",strerror(errno));
    return 0;
#undef TRANS
}
static struct arena *arena_at(struct gkvm_engine *e,uint64_t a) {
    for(struct arena *r=e->arenas;r;r=r->next) if(r->base==(a&~(ARENA-1))) return r;
    return NULL;
}
static int region(struct gkvm_engine *e,int slot,uint64_t a,void *host,uint64_t n) {
    struct kvm_userspace_memory_region r={.slot=(uint32_t)slot,.guest_phys_addr=a,.memory_size=n,.userspace_addr=(uintptr_t)host};
    if(ioctl(e->vm,KVM_SET_USER_MEMORY_REGION,&r)<0) return fail(GKVM_ERR,"KVM memslot %d: %s",slot,strerror(errno));
    return 0;
}
static uint64_t *pte(struct gkvm_engine *e,uint64_t a,int create) {
    uint64_t *tab=(uint64_t *)e->pool;
    for(int level=0;level<3;level++) {
        unsigned idx=(a>>(39-9*level))&511;
        if(!(tab[idx]&1)) {
            if(!create) return NULL;
            if(e->used+PAGE>POOL) { fail(GKVM_ERR_NOMEM,"private page-table pool exhausted (16MB)"); return NULL; }
            uint64_t addr=PRIVATE+e->used; e->used+=PAGE; tab[idx]=addr|3;
        }
        tab=(uint64_t *)(e->pool+((tab[idx]&0x000000fffffff000ULL)-PRIVATE));
    }
    return &tab[(a>>12)&511];
}
static uint64_t descriptor(uint64_t a,uint32_t prot,int user) {
    if(!prot && user) return 0;
    uint64_t d=a|3|(1ULL<<10)|(3ULL<<8); /* AF, inner-shareable, MAIR[0] */
    if(user) d|=1ULL<<6; /* EL0 access */
    if(!(prot&2)) d|=1ULL<<7;
    if(user || !(prot&4)) d|=1ULL<<53; /* PXN */
    if(!user || !(prot&4)) d|=1ULL<<54; /* UXN */
    return d;
}
static int valid_range(uint64_t a,uint64_t n,int aligned) {
    if(a>=PRIVATE || n>PRIVATE-a || (aligned && ((!n)||((a|n)&(PAGE-1)))))
        return fail(GKVM_ERR,"invalid guest range (4KB mappings, addresses below 0xff00000000)");
    return 0;
}
static int valid_prot(uint32_t p) {
    if((p&~7U) || ((p&4)&&!(p&3))) return fail(GKVM_ERR,"unsupported protection: use R=1 W=2 X=4; execute-only unavailable");
    return 0;
}
static int mapped(struct gkvm_engine *e,uint64_t a,uint64_t n) {
    if(valid_range(a,n,0)) return GKVM_ERR;
    for(uint64_t p=a&~(PAGE-1);n && p<a+n;p+=PAGE) {
        struct arena *r=arena_at(e,p);
        if(!r || !r->present[(p-r->base)/PAGE]) return fail(GKVM_ERR_UNMAPPED,"unmapped guest page 0x%llx",(unsigned long long)p);
    }
    return 0;
}
int gkvm_mem_map(struct gkvm_engine *e,uint64_t a,uint64_t n,uint32_t prot) {
    if(complete(e)||valid_range(a,n,1)||valid_prot(prot)) return GKVM_ERR;
    for(uint64_t p=a;p<a+n;p+=PAGE) { struct arena *r=arena_at(e,p); if(r&&r->present[(p-r->base)/PAGE]) return fail(GKVM_ERR,"map overlaps existing guest page"); }
    /* Allocate all resources before exposing any page. Failed allocations can
     * retain empty arenas/tables but never leave a partially mapped request. */
    for(uint64_t p=a;p<a+n;p+=PAGE) {
        if(!arena_at(e,p)) {
            if(e->next_slot>=e->slots) return fail(GKVM_ERR_NOMEM,"KVM memslot limit reached by retained 2MB arenas");
            struct arena *r=calloc(1,sizeof(*r)); if(!r) return fail(GKVM_ERR_NOMEM,"arena allocation failed");
            r->host=mmap(NULL,ARENA,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            if(r->host==MAP_FAILED) { free(r); return fail(GKVM_ERR_NOMEM,"arena mmap: %s",strerror(errno)); }
            r->base=p&~(ARENA-1);
            if(region(e,e->next_slot,r->base,r->host,ARENA)) { munmap(r->host,ARENA); free(r); return GKVM_ERR; }
            e->next_slot++; r->next=e->arenas; e->arenas=r;
        }
        if(!pte(e,p,1)) return GKVM_ERR_NOMEM;
    }
    for(uint64_t p=a;p<a+n;p+=PAGE) { struct arena *r=arena_at(e,p); size_t i=(p-r->base)/PAGE; r->present[i]=1; r->prot[i]=prot; *pte(e,p,0)=descriptor(p,prot,1); }
    e->dirty=1; return 0;
}
int gkvm_mem_unmap(struct gkvm_engine *e,uint64_t a,uint64_t n) {
    if(complete(e)||valid_range(a,n,1)) return GKVM_ERR;
    int rc=mapped(e,a,n); if(rc) return rc;
    for(uint64_t p=a;p<a+n;p+=PAGE) *pte(e,p,0)=0;
    /* Complete the invalidation before zero/reuse, including a remap performed
     * by the same callback before the outer emulation loop resumes. */
    if(gkvm_flush_cache(e)) { e->broken=1; return GKVM_ERR_RUN; }
    for(uint64_t p=a;p<a+n;p+=PAGE) { struct arena *r=arena_at(e,p); size_t i=(p-r->base)/PAGE; r->present[i]=r->prot[i]=0; memset(r->host+i*PAGE,0,PAGE); }
    e->dirty=1; return 0;
}
int gkvm_mem_protect(struct gkvm_engine *e,uint64_t a,uint64_t n,uint32_t prot) {
    if(complete(e)||valid_range(a,n,1)||valid_prot(prot)) return GKVM_ERR;
    int rc=mapped(e,a,n); if(rc) return rc;
    /* Use a full break-before-make sequence even for permission-only changes.
     * The old translation is gone before installing replacement descriptors. */
    for(uint64_t p=a;p<a+n;p+=PAGE) *pte(e,p,0)=0;
    if(gkvm_flush_cache(e)) { e->broken=1; return GKVM_ERR_RUN; }
    for(uint64_t p=a;p<a+n;p+=PAGE) { struct arena *r=arena_at(e,p); r->prot[(p-r->base)/PAGE]=prot; *pte(e,p,0)=descriptor(p,prot,1); }
    e->dirty=1; return 0;
}
static int memory(struct gkvm_engine *e,uint64_t a,void *buf,uint64_t n,int write) {
    if(complete(e)) return GKVM_ERR;
    if(n && !buf) return fail(GKVM_ERR,"null memory buffer");
    int rc=mapped(e,a,n); if(rc) return rc;
    while(n) { struct arena *r=arena_at(e,a); uint64_t off=a-r->base, part=ARENA-off; if(part>n) part=n;
        if(write) { memcpy(r->host+off,buf,part); __builtin___clear_cache((char *)r->host+off,(char *)r->host+off+part); }
        else memcpy(buf,r->host+off,part);
        a+=part; buf=(char *)buf+part; n-=part;
    }
    if(write) e->dirty=1;
    return 0;
}
int gkvm_mem_read(struct gkvm_engine *e,uint64_t a,void *p,uint64_t n) { return memory(e,a,p,n,0); }
int gkvm_mem_write(struct gkvm_engine *e,uint64_t a,const void *p,uint64_t n) { return memory(e,a,(void *)p,n,1); }
static uint64_t reg_id(int r) {
    if(r>=0&&r<=30) return CORE(regs.regs[0])+2*r;
    switch(r) { case GKVM_REG_LR:return CORE(regs.regs[30]); case GKVM_REG_SP:return CORE(regs.sp); case GKVM_REG_PC:return CORE(regs.pc); case GKVM_REG_NZCV:case GKVM_REG_CPSR:return CORE(regs.pstate); case GKVM_REG_TPIDR_EL0:return TPIDR; default:return 0; }
}
int gkvm_reg_read(struct gkvm_engine *e,int r,uint64_t *p) {
    if(complete(e)) return GKVM_ERR; uint64_t id=reg_id(r);
    if(!id||!p) return fail(GKVM_ERR_REG,"invalid register read %d",r);
    return one(e,id,p,0);
}
int gkvm_reg_write(struct gkvm_engine *e,int r,uint64_t v) {
    if(complete(e)) return GKVM_ERR; uint64_t id=reg_id(r);
    if(!id) return fail(GKVM_ERR_REG,"invalid register write %d",r);
    if(r==GKVM_REG_NZCV) { uint64_t old; if(one(e,id,&old,0)) return GKVM_ERR_REG; v=(old&~0xf0000000ULL)|(v&0xf0000000ULL); }
    if(r==GKVM_REG_CPSR) { if(v&0x1f) return fail(GKVM_ERR_REG,"only AArch64 EL0t PSTATE is supported"); v|=EL0_PSTATE; }
    return put(e,id,v);
}
int gkvm_read_gpregs(struct gkvm_engine *e,uint64_t *out) {
    if(!out) return fail(GKVM_ERR_REG,"null register buffer");
    for(int i=0;i<34;i++) if(gkvm_reg_read(e,i,&out[i])) return GKVM_ERR_REG;
    return 0;
}
void *gkvm_context_alloc(void) { void *p=calloc(1,sizeof(struct context)); if(!p) fail(GKVM_ERR_NOMEM,"context allocation failed"); return p; }
void gkvm_context_free(void *p) { free(p); }
int gkvm_context_save(struct gkvm_engine *e,void *p) {
    if(!p) return fail(GKVM_ERR,"null context"); if(complete(e)) return GKVM_ERR;
    struct context tmp={0}; if(snapshot(e,&tmp,0)) return GKVM_ERR; tmp.owner=e; tmp.valid=1; *(struct context *)p=tmp; return 0;
}
int gkvm_context_restore(struct gkvm_engine *e,void *p) {
    struct context *c=p; if(!c||!c->valid||c->owner!=e) return fail(GKVM_ERR,"invalid context or different engine");
    if(complete(e)) return GKVM_ERR;
    if(snapshot(e,c,1)) { e->broken=1; return GKVM_ERR; } return 0;
}
/* All instructions are position independent and use no general registers.
 * SP_EL1 permanently addresses the EL1-only Device MMIO doorbell. */
__asm__(".pushsection .rodata\n.balign 4\n"
        "gkvm_tramp_begin:\n dsb ish\n tlbi vmalle1is\n dsb ish\n ic iallu\n dsb ish\n isb\n str xzr, [sp]\n b .\n"
        "gkvm_tramp_end:\n.popsection\n");
extern const char gkvm_tramp_begin[],gkvm_tramp_end[];
static int run_once(struct gkvm_engine *e,int maintenance) {
    sigset_t set,old; sigemptyset(&set); sigaddset(&set,kick_signal);
    int err=pthread_sigmask(SIG_UNBLOCK,&set,&old);
    if(err) return fail(GKVM_ERR_RUN,"unblock KVM kick signal: %s",strerror(err));
    pthread_mutex_lock(&e->lock);
    /* Stop remains latched for the whole emu_start, including callbacks. A
     * maintenance run ignores it only to finish restoring a safe context. */
    __atomic_store_n(&e->run->immediate_exit,(!maintenance&&atomic_load(&e->stop))?1:0,__ATOMIC_RELEASE);
    pthread_mutex_unlock(&e->lock);
    int rc=ioctl(e->cpu,KVM_RUN,0), saved=errno;
    err=pthread_sigmask(SIG_SETMASK,&old,NULL);
    if(err) return fail(GKVM_ERR_RUN,"restore KVM signal mask: %s",strerror(err));
    if(rc<0) { if(saved==EINTR) return 1; return fail(GKVM_ERR_RUN,"KVM_RUN: %s",strerror(saved)); }
    if(e->run->exit_reason==KVM_EXIT_MMIO) e->pending=1;
    return 0;
}
int gkvm_flush_cache(struct gkvm_engine *e) {
    if(complete(e)) return GKVM_ERR;
    struct context c={0}; if(snapshot(e,&c,0)) return GKVM_ERR;
    struct kvm_guest_debug off={0};
    if(ioctl(e->cpu,KVM_SET_GUEST_DEBUG,&off)<0) return fail(GKVM_ERR,"disable guest debug: %s",strerror(errno));
    if(put(e,CORE(regs.pc),TRAMP)||put(e,CORE(regs.pstate),0x3c5)) { e->broken=1; return GKVM_ERR; }
    int rc;
    do { rc=run_once(e,1); } while(rc==1);
    if(rc || e->run->exit_reason!=KVM_EXIT_MMIO || e->run->mmio.phys_addr!=DOORBELL || !e->run->mmio.is_write || e->run->mmio.len!=8) {
        e->broken=1; return fail(GKVM_ERR_RUN,"maintenance trampoline failed (exit=%u)",e->run->exit_reason);
    }
    if(complete(e)||snapshot(e,&c,1)) { e->broken=1; return GKVM_ERR; }
    e->dirty=0; return 0;
}
static int breakpoint(struct gkvm_engine *e,uint64_t until) {
    struct kvm_guest_debug d={.control=until?(KVM_GUESTDBG_ENABLE|KVM_GUESTDBG_USE_HW):0};
    d.arch.dbg_bvr[0]=until; d.arch.dbg_bcr[0]=1|(2<<1)|(15<<5); /* E, PMC=EL0, BAS=all */
    if(ioctl(e->cpu,KVM_SET_GUEST_DEBUG,&d)<0) return fail(GKVM_ERR,"set until breakpoint: %s",strerror(errno));
    return 0;
}
int gkvm_emu_stop(struct gkvm_engine *e) {
    pthread_mutex_lock(&e->lock); atomic_store(&e->stop,1);
    if(e->run) __atomic_store_n(&e->run->immediate_exit,1,__ATOMIC_RELEASE);
    int rc=e->running?pthread_kill(e->runner,kick_signal):0;
    pthread_mutex_unlock(&e->lock);
    return rc?fail(GKVM_ERR,"signal KVM runner: %s",strerror(rc)):0;
}
int gkvm_prepare_start(struct gkvm_engine *e) {
    pthread_mutex_lock(&e->lock);
    if(e->running) { pthread_mutex_unlock(&e->lock); return fail(GKVM_ERR,"nested emu_start is unsupported"); }
    atomic_store(&e->stop,0);
    pthread_mutex_unlock(&e->lock);
    return 0;
}
void gkvm_set_intr_cb(struct gkvm_engine *e,uint64_t id) { e->cbid=id; }
int gkvm_emu_start(struct gkvm_engine *e,uint64_t begin,uint64_t until) {
    if((begin|until)&3 || begin>=PRIVATE || until>=PRIVATE) return fail(GKVM_ERR,"invalid begin/until PC");
    if(complete(e)) return GKVM_ERR;
    pthread_mutex_lock(&e->lock);
    if(e->running) { pthread_mutex_unlock(&e->lock); return fail(GKVM_ERR,"nested emu_start is unsupported"); }
    e->runner=pthread_self(); e->running=1;
    pthread_mutex_unlock(&e->lock);
    int rc=put(e,CORE(regs.pc),begin);
    while(!rc) {
        if(complete(e)) { rc=GKVM_ERR_RUN; break; }
        uint64_t pc,pstate;
        if(one(e,CORE(regs.pc),&pc,0)||one(e,CORE(regs.pstate),&pstate,0)) { rc=GKVM_ERR; break; }
        int in_vector=(pstate&15)!=0;
        /* A kick can arrive after exception entry but before the vector STR.
         * Drain that bounded EL1 sequence even after Stop so contexts never
         * expose an internal PC or lose an already-issued SVC. */
        if(atomic_load(&e->stop) && !in_vector) break;
        if(until && pc==until && !in_vector) break;
        if(e->dirty && gkvm_flush_cache(e)) { rc=GKVM_ERR_RUN; break; }
        if(breakpoint(e,until)) { rc=GKVM_ERR; break; }
        rc=run_once(e,in_vector); if(rc==1) { rc=0; continue; } if(rc) break;
        if(e->run->exit_reason==KVM_EXIT_DEBUG) {
            if(one(e,CORE(regs.pc),&pc,0)) { rc=GKVM_ERR; break; }
            if(until && pc==until) break;
            rc=fail(GKVM_ERR_RUN,"unexpected debug exception at 0x%llx",(unsigned long long)pc); break;
        }
        if(e->run->exit_reason!=KVM_EXIT_MMIO) { rc=fail(GKVM_ERR_RUN,"unexpected KVM exit %u",e->run->exit_reason); break; }
        int door=e->run->mmio.phys_addr==DOORBELL && e->run->mmio.is_write && e->run->mmio.len==8;
        if(complete(e)) { rc=GKVM_ERR_RUN; break; }
        uint64_t esr,elr,spsr,far;
        if(one(e,CORE(regs.pc),&pc,0)||one(e,ESR,&esr,0)||one(e,CORE(elr_el1),&elr,0)||one(e,CORE(spsr[0]),&spsr,0)||one(e,FAR,&far,0)) { rc=GKVM_ERR; break; }
        /* The lower-EL A64 synchronous vector is +0x400. Its STR completes
         * at +0x404. Reject internal faults instead of fabricating an EL0 PC. */
        if(!door || pc!=VECTOR+0x404 || (spsr&0x1f)) { e->broken=1; rc=fail(GKVM_ERR_RUN,"unexpected MMIO/vector state pc=0x%llx",(unsigned long long)pc); break; }
        if(put(e,CORE(regs.pc),elr)||put(e,CORE(regs.pstate),spsr)) { e->broken=1; rc=GKVM_ERR; break; }
        unsigned ec=(unsigned)(esr>>26);
        if((ec==0x20 || ec==0x24) && e->cbid) {
            unsigned fsc=esr&63;
            int permission=(fsc>=12 && fsc<=15);
            unsigned type=ec==0x20?(permission?24:21):((esr&(1ULL<<6))?(permission?22:20):(permission?23:19));
            unsigned size=(ec==0x24 && (esr&(1ULL<<24)))?(1U<<((esr>>22)&3)):0;
            /* ESR does not always provide the source register or access width;
             * value=0 and size=0 explicitly mean unavailable diagnostics. */
            if(goKvmMemInvalidHook(e->cbid,type,far,size,0)) continue;
        }
        if(ec!=0x15 || !e->cbid) { rc=fail(GKVM_ERR_RUN,"guest exception ESR=0x%llx FAR=0x%llx PC=0x%llx",(unsigned long long)esr,(unsigned long long)far,(unsigned long long)elr); break; }
        goKvmIntrHook(e->cbid,(uint32_t)(esr&0xffff));
    }
    /* No incomplete MMIO may escape to context save, direct resume or free. */
    if(e->pending && complete(e)) rc=GKVM_ERR_RUN;
    struct kvm_guest_debug off={0};
    if(ioctl(e->cpu,KVM_SET_GUEST_DEBUG,&off)<0 && !rc) rc=fail(GKVM_ERR,"clear guest breakpoint: %s",strerror(errno));
    pthread_mutex_lock(&e->lock); e->running=0; pthread_mutex_unlock(&e->lock);
    return rc;
}
void gkvm_free(struct gkvm_engine *e) {
    if(!e) return;
    if(e->cpu>=0) close(e->cpu);
    if(e->run && e->run!=MAP_FAILED) munmap(e->run,e->run_size);
    if(e->vm>=0) close(e->vm);
    while(e->arenas) { struct arena *r=e->arenas; e->arenas=r->next; munmap(r->host,ARENA); free(r); }
    if(e->pool && e->pool!=MAP_FAILED) munmap(e->pool,POOL);
    if(e->dev>=0) close(e->dev);
    pthread_mutex_destroy(&e->lock); free(e);
}
struct gkvm_engine *gkvm_new(void) {
    error_text[0]=0;
    if(sysconf(_SC_PAGESIZE)!=PAGE) { fail(GKVM_ERR,"KVM backend requires a 4096-byte host page size"); return NULL; }
    pthread_once(&signal_once,install_signal);
    if(signal_error) { fail(GKVM_ERR,"KVM Stop requires a registered SIGRTMIN+6 handler (Go: os/signal.Notify before new)"); return NULL; }
    struct gkvm_engine *e=calloc(1,sizeof(*e)); if(!e) { fail(GKVM_ERR_NOMEM,"engine allocation failed"); return NULL; }
    e->dev=e->vm=e->cpu=-1; atomic_init(&e->stop,0);
    int err=pthread_mutex_init(&e->lock,NULL); if(err) { free(e); fail(GKVM_ERR,"mutex init: %s",strerror(err)); return NULL; }
#define REQUIRE(test,msg) do { if(!(test)) { fail(GKVM_ERR,"%s: %s",msg,strerror(errno)); goto bad; } } while(0)
    e->dev=open("/dev/kvm",O_RDWR|O_CLOEXEC); REQUIRE(e->dev>=0,"open /dev/kvm");
    REQUIRE(ioctl(e->dev,KVM_GET_API_VERSION,0)==KVM_API_VERSION,"KVM API version mismatch");
    REQUIRE(ioctl(e->dev,KVM_CHECK_EXTENSION,KVM_CAP_IMMEDIATE_EXIT)>0,"KVM_CAP_IMMEDIATE_EXIT required");
    REQUIRE(ioctl(e->dev,KVM_CHECK_EXTENSION,KVM_CAP_SET_GUEST_DEBUG)>0,"KVM guest debug required");
    REQUIRE(ioctl(e->dev,KVM_CHECK_EXTENSION,KVM_CAP_VCPU_EVENTS)>0,"KVM vCPU events required");
    REQUIRE(ioctl(e->dev,KVM_CHECK_EXTENSION,KVM_CAP_ARM_VM_IPA_SIZE)>=40,"40-bit KVM IPA required");
    e->slots=ioctl(e->dev,KVM_CHECK_EXTENSION,KVM_CAP_NR_MEMSLOTS); REQUIRE(e->slots>1,"KVM memslots unavailable");
    e->vm=ioctl(e->dev,KVM_CREATE_VM,KVM_VM_TYPE_ARM_IPA_SIZE(40)); REQUIRE(e->vm>=0,"KVM_CREATE_VM");
    e->cpu=ioctl(e->vm,KVM_CREATE_VCPU,0); REQUIRE(e->cpu>=0,"KVM_CREATE_VCPU");
    struct kvm_vcpu_init init={0}; REQUIRE(ioctl(e->vm,KVM_ARM_PREFERRED_TARGET,&init)==0,"KVM preferred target");
    REQUIRE(ioctl(e->cpu,KVM_ARM_VCPU_INIT,&init)==0,"KVM_ARM_VCPU_INIT");
    int run_size=ioctl(e->dev,KVM_GET_VCPU_MMAP_SIZE,0); REQUIRE(run_size>=(int)sizeof(struct kvm_run),"KVM run mapping size");
    e->run_size=(size_t)run_size; e->run=mmap(NULL,e->run_size,PROT_READ|PROT_WRITE,MAP_SHARED,e->cpu,0); REQUIRE(e->run!=MAP_FAILED,"KVM run mmap");
    e->pool=mmap(NULL,POOL,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); REQUIRE(e->pool!=MAP_FAILED,"private pool mmap");
    if(region(e,0,PRIVATE,e->pool,POOL)) goto bad;
    e->next_slot=1; e->used=3*PAGE;
    /* Every vector starts with STR XZR,[SP_EL1], then loops if accidentally
     * resumed without normalization. SP_EL0 remains untouched. */
    for(int i=0;i<16;i++) { uint32_t *v=(uint32_t *)(e->pool+PAGE+i*128); v[0]=0xf90003ff; v[1]=0x14000000; }
    memcpy(e->pool+2*PAGE,gkvm_tramp_begin,(size_t)(gkvm_tramp_end-gkvm_tramp_begin));
    __builtin___clear_cache((char *)e->pool+PAGE,(char *)e->pool+3*PAGE);
    /* Only code pages and doorbell need EL1 virtual mappings; table walks use
     * physical pool addresses. Guest EL0 can access neither. */
    uint64_t *p=pte(e,VECTOR,1); if(!p) goto bad; *p=descriptor(VECTOR,5,0);
    p=pte(e,TRAMP,1); if(!p) goto bad; *p=descriptor(TRAMP,5,0);
    p=pte(e,DOORBELL,1); if(!p) goto bad; *p=descriptor(DOORBELL,3,0)|(1ULL<<2); /* MAIR[1]=Device nGnRE */
    /* T0SZ=24 (40bit), WBWA walks, inner shareable, TTBR1 disabled, IPS=40bit.
     * Root is level0 because 40-bit VA exceeds the 39-bit level1 capacity. */
    if(put(e,SYS(3,0,2,0,2),24|(1ULL<<8)|(1ULL<<10)|(3ULL<<12)|(1ULL<<23)|(2ULL<<32)) ||
       put(e,SYS(3,0,10,2,0),0x04ff) || put(e,SYS(3,0,2,0,0),PRIVATE) ||
       put(e,SYS(3,0,2,0,1),0) || put(e,SYS(3,0,12,0,0),VECTOR) ||
       put(e,SYS(3,0,1,0,2),3ULL<<20) || /* CPACR FPEN */
       put(e,SYS(3,0,1,0,0),0x30d00800ULL|1|4|(1<<12)) ||
       put(e,CORE(sp_el1),DOORBELL) || put(e,CORE(regs.pstate),EL0_PSTATE)) goto bad;
    e->dirty=1; return e;
bad: gkvm_free(e); return NULL;
#undef REQUIRE
}
int gkvm_vm_supported(void) { struct gkvm_engine *e=gkvm_new(); if(!e) return 0; gkvm_free(e); return 1; }
