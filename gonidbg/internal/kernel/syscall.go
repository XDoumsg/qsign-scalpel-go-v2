package kernel

import (
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"io"
	"os"
	"sync"
	"time"
)

const BrkBase = 0x30000000

const (
	SYS_getcwd            = 17
	SYS_mkdirat           = 34
	SYS_unlinkat          = 35
	SYS_renameat          = 38
	SYS_ioctl             = 29
	SYS_faccessat         = 48
	SYS_openat            = 56
	SYS_close             = 57
	SYS_pipe2             = 59
	SYS_readv             = 65
	SYS_setpriority       = 140
	SYS_times             = 153
	SYS_getrusage         = 165
	SYS_getdents64        = 61
	SYS_lseek             = 62
	SYS_read              = 63
	SYS_write             = 64
	SYS_writev            = 66
	SYS_pread64           = 67
	SYS_ppoll             = 73
	SYS_readlinkat        = 78
	SYS_newfstatat        = 79
	SYS_fstat             = 80
	SYS_exit              = 93
	SYS_exit_group        = 94
	SYS_set_tid_address   = 96
	SYS_futex             = 98
	SYS_set_robust_list   = 99
	SYS_nanosleep         = 101
	SYS_clock_gettime     = 113
	SYS_clock_getres      = 114
	SYS_clockNanosleep    = 115
	SYS_gettimeofday      = 169
	SYS_sched_yield       = 124
	SYS_sched_getaffinity = 123
	SYS_kill              = 129
	SYS_rt_sigaction      = 134
	SYS_rt_sigprocmask    = 135
	SYS_rt_sigtimedwait   = 137
	SYS_tgkill            = 131
	SYS_uname             = 160
	SYS_getpid            = 172
	SYS_getppid           = 173
	SYS_getuid            = 174
	SYS_geteuid           = 175
	SYS_gettid            = 178
	SYS_sysinfo           = 179
	SYS_brk               = 214
	SYS_munmap            = 215
	SYS_mremap            = 216
	SYS_clone             = 220
	SYS_mmap              = 222
	SYS_mprotect          = 226
	SYS_msync             = 227
	SYS_mincore           = 232
	SYS_madvise           = 233
	SYS_prctl             = 167
	SYS_prlimit64         = 261
	SYS_getrandom         = 278
	SYS_statx             = 291
	// sockets (bionic on android routes these as real syscalls)
	SYS_socket      = 198
	SYS_connect     = 203
	SYS_sendto      = 206
	SYS_recvfrom    = 207
	SYS_setsockopt  = 208
	SYS_sigaltstack = 132
)

const (
	ENOSYS = 38
	EPERM  = 1
	EAGAIN = 11
	EFAULT = 14
	EBADF  = 9
	ENOENT = 2
	EEXIST = 17
	EINVAL = 22
	ERANGE = 34
)

type Context struct {
	B       emu.Backend
	Mem     *memory.Space
	VFS     *vfs.VFS
	Pid     int
	PPid    int
	Verbose bool
	// ErrorWriter receives unconditional diagnostics for missing syscalls.
	// It defaults to os.Stderr when nil.
	ErrorWriter io.Writer
	// RandomSource is the per-emulator advancing source shared by random syscalls.
	RandomSource io.Reader
	// Epoch, if non-zero, pins gettimeofday/clock_gettime to this fixed Unix time
	// (seconds) instead of the host clock — for deterministic, reproducible runs
	// (reverse-engineering: the same inputs must yield the same signature).
	Epoch int64
	// ErrnoAddr points at the guest TLS errno cell returned by __errno().
	ErrnoAddr uint64
	UID       int32
	// TraceContext, when set by the emulator layer, annotates syscall traces
	// with scheduler/thread metadata. It is trace-only and must not affect guest
	// syscall semantics.
	TraceContext func(pc, lr uint64) string
	CurrentTID   func() int
	// ThreadExists reports live guest tasks, never host process existence.
	ThreadExists func(int) bool
	// CloneThread, when set, turns clone(CLONE_VM|CLONE_THREAD) into a
	// cooperative fiber. It reports the new tid.
	CloneThread func(flags, stack, arg uint64) (int, bool)
	// PollWait waits until readiness or timeout, returning 0, or a negative
	// guest errno on interruption. A negative duration means infinite wait.
	// The hook owns task parking and timeout accounting. A scheduler hook may
	// Stop and return provisionally, then PollReady and replace X0 before task
	// resumption. Without a hook, finite waits use host sleep and
	// infinite waits return ENOSYS. Context fd state remains single-threaded.
	PollWait func(time.Duration) int64
	// PipeReadWait parks the current task. retry runs outside the SVC hook;
	// -11 means still waiting, any other result completes the pending read.
	PipeReadWait func(retry func() int64) int64
	// SignalWait parks a finite signal wait; retry owns a captured TID and mask.
	// The scheduler checks interruption without consuming pending signals before
	// retry, then replaces the provisional result on readiness/EINTR/EAGAIN timeout.
	SignalWait func(time.Duration, func() int64, func() bool) int64

	brkCur    uint64 // current program break (0 = uninitialized)
	Exited    bool   // guest called exit/exit_group
	ExitCode  int
	timeStart time.Time

	resourceLimits map[uint32]ResourceLimit
	robustLists    map[int64]uint64
	signalMasks    signalMaskState
	prctl          prctlState
	// cpu accumulates measured guest work so the CPU clocks, times() and
	// getrusage() can report guest CPU time instead of host elapsed time.
	cpu            cpuAccount
	fileMappings   []privateFileMapping
	// sharedObjects holds the backings for MAP_SHARED file mappings. Each is one
	// host buffer that every mapping of the same file region is aliased onto, so
	// the mappings genuinely observe one another and the bytes can be flushed
	// back to the file.
	sharedObjects []*sharedObject
	files          map[int32]*openFile
	nextFd         int32
	nextInode      uint64
	fileObjects    map[string]*fileObject // path namespace; values may be tombstones
	wfiles         map[string][]byte      // writable in-memory FS overlay (e.g. /mssdk/ml/*)
	dirs           map[string]bool        // directories created via mkdirat; fileObjects retain directory identity
	// Some bionic remove()/rename probes in libfekit expect a failed rename of
	// the same transient name to leave a stat-visible placeholder, matching KQ's
	// AndroidFileIO behavior for this path.
	renameProbePtr  uint64
	renameProbePath string
}

type openFile struct {
	path      string
	object    *fileObject
	snapshot  bool   // dynamic proc/sys files retain per-open content
	data      []byte // dynamic or legacy read-only snapshot
	pos       int64
	writable  bool // backed by Context.wfiles[path]
	dir       bool
	entries   []vfs.DirEntry
	chardev   bool
	pipe      *pipePair
	pipeRead  bool
	pipeFlags uint64
	socket    *socketState // identity survives connect changing path
}

type pipePair struct {
	data []byte
}

type Handler func(c *Context, args [6]uint64) int64

var table = map[uint64]Handler{
	SYS_getpid:          func(c *Context, _ [6]uint64) int64 { return int64(c.Pid) },
	SYS_getppid:         func(c *Context, _ [6]uint64) int64 { return c.ppid() },
	SYS_gettid:          func(c *Context, _ [6]uint64) int64 { return c.tid() },
	SYS_getuid:          func(c *Context, _ [6]uint64) int64 { return c.uid() },
	SYS_geteuid:         func(c *Context, _ [6]uint64) int64 { return c.uid() },
	SYS_sched_yield:     func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_set_tid_address: func(c *Context, _ [6]uint64) int64 { return c.tid() },
	SYS_set_robust_list: sysSetRobustList,
	100:                 sysGetRobustList,
	SYS_rt_sigaction:    func(c *Context, a [6]uint64) int64 { return c.signalMasks.sigaction(c, a) },
	SYS_tgkill:          sysTgkill,
	SYS_kill:            sysKill,
	SYS_rt_sigtimedwait: sysSigtimedwait,
	SYS_rt_sigprocmask:  func(c *Context, a [6]uint64) int64 { return c.signalMasks.procmask(c, a) },
	SYS_prctl:           func(c *Context, a [6]uint64) int64 { return c.prctl.handle(c, a) },
	SYS_madvise:         sysMadvise,
	SYS_mincore:         sysMincore,

	SYS_mmap:     sysMmap,
	SYS_mremap:   sysMremap,
	SYS_munmap:   sysMunmap,
	SYS_mprotect: sysMprotect,
	SYS_msync:    sysMsync,

	SYS_exit:       sysExit,
	SYS_exit_group: sysExitGroup,

	SYS_brk:               sysBrk,
	SYS_openat:            sysOpenat,
	SYS_close:             sysClose,
	SYS_read:              sysRead,
	SYS_write:             sysWrite,
	SYS_writev:            sysWritev,
	SYS_readlinkat:        sysReadlinkat,
	SYS_newfstatat:        sysNewfstatat,
	SYS_fstat:             sysFstat,
	SYS_faccessat:         sysFaccessat,
	SYS_mkdirat:           sysMkdirat,
	SYS_unlinkat:          sysUnlinkat,
	SYS_renameat:          sysRenameat,
	SYS_lseek:             sysLseek,
	SYS_getcwd:            sysGetcwd,
	SYS_getdents64:        sysGetdents64,
	SYS_clock_gettime:     sysClockGettime,
	SYS_clock_getres:      sysClockGetres,
	SYS_gettimeofday:      sysGettimeofday,
	SYS_uname:             sysUname,
	SYS_sysinfo:           sysSysinfo,
	SYS_getrandom:         sysGetrandomChecked,
	SYS_prlimit64:         sysPrlimit64,
	SYS_futex:             sysFutex,
	SYS_ioctl:             sysIoctl,
	SYS_statx:             sysStatx,
	SYS_sched_getaffinity: sysSchedGetaffinity,
	SYS_socket:            sysSocket,
	SYS_connect:           sysConnect,
	SYS_sendto:            sysSendto,
	SYS_recvfrom:          sysRecvfrom,
	SYS_ppoll:             sysPpoll,
	SYS_nanosleep:         sysNanosleep,
	SYS_clockNanosleep:    sysNanosleep,
	SYS_sigaltstack:       sysSigaltstack,
	SYS_pipe2:             sysPipe2,
	SYS_readv:             sysReadv,
	SYS_setpriority:       func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_setsockopt:        sysSetsockopt,
	SYS_times:             sysTimes,
	SYS_getrusage:         sysGetrusage,
	SYS_clone:             sysClone,
}

var Names = map[uint64]string{
	SYS_getcwd: "getcwd", SYS_ioctl: "ioctl", SYS_faccessat: "faccessat",
	SYS_openat: "openat", SYS_close: "close", SYS_getdents64: "getdents64",
	SYS_lseek: "lseek", SYS_read: "read", SYS_write: "write", SYS_writev: "writev",
	SYS_pipe2: "pipe2", SYS_readv: "readv", SYS_setpriority: "setpriority",
	SYS_times: "times", SYS_setsockopt: "setsockopt", SYS_getrusage: "getrusage", SYS_clone: "clone",
	SYS_pread64: "pread64", SYS_ppoll: "ppoll", SYS_readlinkat: "readlinkat",
	SYS_newfstatat: "newfstatat", SYS_fstat: "fstat", SYS_exit: "exit",
	SYS_exit_group: "exit_group", SYS_set_tid_address: "set_tid_address",
	SYS_futex: "futex", SYS_set_robust_list: "set_robust_list",
	SYS_clock_gettime: "clock_gettime", SYS_clock_getres: "clock_getres", SYS_uname: "uname", SYS_getpid: "getpid",
	SYS_getppid: "getppid", SYS_getuid: "getuid", SYS_geteuid: "geteuid",
	SYS_gettid: "gettid", SYS_sysinfo: "sysinfo", SYS_brk: "brk",
	SYS_unlinkat: "unlinkat", SYS_renameat: "renameat",
	SYS_munmap: "munmap", SYS_mremap: "mremap", SYS_mmap: "mmap",
	SYS_mprotect: "mprotect", SYS_mincore: "mincore", SYS_madvise: "madvise", SYS_prctl: "prctl",
	SYS_msync: "msync",
	SYS_prlimit64: "prlimit64", SYS_getrandom: "getrandom", SYS_statx: "statx",
	SYS_socket: "socket", SYS_connect: "connect",
	SYS_sendto: "sendto", SYS_recvfrom: "recvfrom", SYS_rt_sigaction: "rt_sigaction",
	SYS_rt_sigprocmask: "rt_sigprocmask", SYS_sched_yield: "sched_yield",
	SYS_kill: "kill", SYS_tgkill: "tgkill", SYS_rt_sigtimedwait: "rt_sigtimedwait",
	SYS_sched_getaffinity: "sched_getaffinity", SYS_nanosleep: "nanosleep",
	SYS_clockNanosleep: "clock_nanosleep", SYS_sigaltstack: "sigaltstack",
}

var (
	syscallTraceOnce sync.Once
	syscallTraceFile *os.File
	syscallTraceSeq  uint64
	readTraceOnce    sync.Once
	readTraceFile    *os.File
	readTraceSeq     uint64
)

const mapFixed = 0x10

const mapPrivate = 0x02

const (
	mapShared = 0x01
	// MAP_SHARED_VALIDATE is MAP_SHARED with a validation pass that this
	// emulator cannot meaningfully perform; it shares the same sharing bits.
	mapSharedValidate = 0x03
)

const (
	oWRONLY = 0x1
	oRDWR   = 0x2
	oCREAT  = 0x40
	oTRUNC  = 0x200
	oAPPEND = 0x400
)
