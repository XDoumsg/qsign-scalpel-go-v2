// Package kernel emulates the Linux ARM64 syscall interface reached via the
// SVC instruction. The CPU backend's interrupt hook calls Dispatch, which
// reads x8 (syscall number) + x0..x5 (args) and writes the result back to x0 —
// exactly what unidbg's ARM64SyscallHandler does.
//
// the target .so does not issue syscalls directly; the *bionic libc* we
// emulate does, on its behalf. So the set that actually fires is "whatever
// libc.so/libm.so touch during JNI_OnLoad + the target call" — a few dozen, not
// the full table. Numbers below are the AArch64 (asm-generic) ABI.
package kernel

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
)

// BrkBase is the guest program-break heap origin (clear of modules/mmap arena).
const BrkBase = 0x30000000

// AArch64 syscall numbers (asm-generic unistd). Only the ones unidbg's handler
// implements / that bionic is likely to invoke on the call path are listed.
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
	SYS_madvise           = 233
	SYS_prctl             = 167
	SYS_prlimit64         = 261
	SYS_getrandom         = 278
	SYS_statx             = 291
	// sockets (bionic on android routes these as real syscalls)
	SYS_socket      = 198
	SYS_connect     = 203
	SYS_sigaltstack = 132
)

// errno values (negated on return per Linux convention).
const (
	ENOSYS = 38
	EPERM  = 1
	EBADF  = 9
	ENOENT = 2
	EEXIST = 17
	EINVAL = 22
	ERANGE = 34
)

// Context is the state a syscall handler operates on.
type Context struct {
	B       emu.Backend
	Mem     *memory.Space
	VFS     *vfs.VFS
	Pid     int
	PPid    int
	Verbose bool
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

	brkCur    uint64 // current program break (0 = uninitialized)
	Exited    bool   // guest called exit/exit_group
	ExitCode  int
	timeStart time.Time

	files  map[int32]*openFile
	nextFd int32
	wfiles map[string][]byte // writable in-memory FS overlay (e.g. /mssdk/ml/*)
	dirs   map[string]bool   // directories created via mkdirat
	// Some bionic remove()/rename probes in libfekit expect a failed rename of
	// the same transient name to leave a stat-visible placeholder, matching KQ's
	// AndroidFileIO behavior for this path.
	renameProbePtr  uint64
	renameProbePath string
}

type openFile struct {
	path     string
	data     []byte // read-only snapshot (VFS files)
	pos      int64
	writable bool // backed by Context.wfiles[path]
	dir      bool
	entries  []vfs.DirEntry
	chardev  bool
}

func (c *Context) fdTable() map[int32]*openFile {
	if c.files == nil {
		c.files = map[int32]*openFile{
			0: {path: "stdin", chardev: true},
			1: {path: "stdout", chardev: true},
			2: {path: "stderr", chardev: true},
		}
		c.nextFd = 3
	}
	return c.files
}

func (c *Context) allocFd() int32 {
	t := c.fdTable()
	for fd := int32(3); ; fd++ {
		if _, used := t[fd]; !used {
			c.nextFd = fd + 1
			return fd
		}
	}
}

func (c *Context) uid() int64 {
	if c.UID > 0 {
		return int64(c.UID)
	}
	return 10000
}

func (c *Context) tid() int64 {
	if c.CurrentTID != nil {
		if tid := c.CurrentTID(); tid > 0 {
			return int64(tid)
		}
	}
	return int64(c.Pid)
}

func (c *Context) ppid() int64 {
	if c.PPid > 0 {
		return int64(c.PPid)
	}
	return 2032
}

// Handler implements one syscall. args are x0..x5. Return value goes to x0
// (negative = -errno).
type Handler func(c *Context, args [6]uint64) int64

// table maps syscall number -> handler. Unimplemented numbers fall through to
// a logged ENOSYS, which is how you discover the next syscall to implement when
// bringing a new .so up.
var table = map[uint64]Handler{
	SYS_getpid:          func(c *Context, _ [6]uint64) int64 { return int64(c.Pid) },
	SYS_getppid:         func(c *Context, _ [6]uint64) int64 { return c.ppid() },
	SYS_gettid:          func(c *Context, _ [6]uint64) int64 { return c.tid() },
	SYS_getuid:          func(c *Context, _ [6]uint64) int64 { return c.uid() },
	SYS_geteuid:         func(c *Context, _ [6]uint64) int64 { return c.uid() },
	SYS_sched_yield:     func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_set_tid_address: func(c *Context, _ [6]uint64) int64 { return c.tid() },
	SYS_set_robust_list: func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_rt_sigaction:    func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_rt_sigprocmask:  func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_prctl:           func(c *Context, _ [6]uint64) int64 { return 0 },
	SYS_madvise:         sysMadvise,

	SYS_mmap:     sysMmap,
	SYS_munmap:   sysMunmap,
	SYS_mprotect: sysMprotect,

	SYS_exit:       sysExit,
	SYS_exit_group: sysExit,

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
	SYS_gettimeofday:      sysGettimeofday,
	SYS_uname:             sysUname,
	SYS_sysinfo:           sysSysinfo,
	SYS_getrandom:         sysGetrandom,
	SYS_prlimit64:         sysPrlimit64,
	SYS_futex:             sysFutex,
	SYS_ioctl:             sysIoctl,
	SYS_statx:             sysStatx,
	SYS_sched_getaffinity: sysSchedGetaffinity,
	SYS_socket:            sysSocket,
	SYS_connect:           sysConnect,
	SYS_nanosleep:         sysNanosleep,
	SYS_clockNanosleep:    sysNanosleep,
	SYS_sigaltstack:       func(c *Context, _ [6]uint64) int64 { return 0 },
}

// Names is the reverse map for tracing.
var Names = map[uint64]string{
	SYS_getcwd: "getcwd", SYS_ioctl: "ioctl", SYS_faccessat: "faccessat",
	SYS_openat: "openat", SYS_close: "close", SYS_getdents64: "getdents64",
	SYS_lseek: "lseek", SYS_read: "read", SYS_write: "write", SYS_writev: "writev",
	SYS_pread64: "pread64", SYS_ppoll: "ppoll", SYS_readlinkat: "readlinkat",
	SYS_newfstatat: "newfstatat", SYS_fstat: "fstat", SYS_exit: "exit",
	SYS_exit_group: "exit_group", SYS_set_tid_address: "set_tid_address",
	SYS_futex: "futex", SYS_set_robust_list: "set_robust_list",
	SYS_clock_gettime: "clock_gettime", SYS_uname: "uname", SYS_getpid: "getpid",
	SYS_getppid: "getppid", SYS_getuid: "getuid", SYS_geteuid: "geteuid",
	SYS_gettid: "gettid", SYS_sysinfo: "sysinfo", SYS_brk: "brk",
	SYS_unlinkat: "unlinkat", SYS_renameat: "renameat",
	SYS_munmap: "munmap", SYS_mremap: "mremap", SYS_mmap: "mmap",
	SYS_mprotect: "mprotect", SYS_madvise: "madvise", SYS_prctl: "prctl",
	SYS_prlimit64: "prlimit64", SYS_getrandom: "getrandom", SYS_statx: "statx",
	SYS_socket: "socket", SYS_connect: "connect", SYS_rt_sigaction: "rt_sigaction",
	SYS_rt_sigprocmask: "rt_sigprocmask", SYS_sched_yield: "sched_yield",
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

func syscallTrace() *os.File {
	syscallTraceOnce.Do(func() {
		path := os.Getenv("GONIDBG_SYSCALL_TRACE")
		if path == "" {
			return
		}
		f, err := os.Create(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[syscall-trace] open %s: %v\n", path, err)
			return
		}
		syscallTraceFile = f
	})
	return syscallTraceFile
}

func readTrace() *os.File {
	readTraceOnce.Do(func() {
		path := os.Getenv("GONIDBG_SYSCALL_READ_TRACE")
		if path == "" {
			return
		}
		f, err := os.Create(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[syscall-read-trace] open %s: %v\n", path, err)
			return
		}
		readTraceFile = f
	})
	return readTraceFile
}

func (c *Context) traceRead(fh *openFile, fd uint64, buf uint64, requested uint64, before int64, ret int64) {
	out := readTrace()
	if out == nil || fh == nil {
		return
	}
	readTraceSeq++
	limit := ret
	if limit < 0 {
		limit = 0
	}
	if limit > 256 {
		limit = 256
	}
	var hexData string
	if limit > 0 {
		if d, err := c.B.MemRead(buf, uint64(limit)); err == nil {
			hexData = hex.EncodeToString(d)
		}
	}
	fmt.Fprintf(out, "%06d fd=%d path=%q pos=%d req=%d ret=%d hex=%s\n",
		readTraceSeq, fd, fh.path, before, requested, ret, hexData)
}

func (c *Context) errnoValue() uint32 {
	if c.ErrnoAddr == 0 {
		return 0
	}
	b, err := c.B.MemRead(c.ErrnoAddr, 4)
	if err != nil || len(b) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

func (c *Context) syscallDetail(num uint64, args [6]uint64) string {
	switch num {
	case SYS_mkdirat, SYS_faccessat, SYS_openat, SYS_readlinkat, SYS_newfstatat, SYS_statx:
		return fmt.Sprintf(" path=%q", c.readCStr(args[1]))
	default:
		return ""
	}
}

func (c *Context) traceSyscall(num uint64, args [6]uint64, ret int64) {
	f := syscallTrace()
	if f == nil {
		return
	}
	syscallTraceSeq++
	name := Names[num]
	if name == "" {
		name = fmt.Sprintf("sys_%d", num)
	}
	pc, _ := c.B.RegRead(emu.RegPC)
	lr, _ := c.B.RegRead(emu.RegLR)
	extra := ""
	if c.TraceContext != nil {
		extra = c.TraceContext(pc, lr)
	}
	fmt.Fprintf(f,
		"%06d nr=%d name=%s args=[0x%x,0x%x,0x%x,0x%x,0x%x,0x%x] ret=%d errno=%d pc=0x%x lr=0x%x%s%s\n",
		syscallTraceSeq, num, name, args[0], args[1], args[2], args[3], args[4], args[5],
		ret, c.errnoValue(), pc, lr, extra, c.syscallDetail(num, args))
}

// TraceSyscall records a syscall that was handled outside Dispatch, e.g. by the
// cooperative scheduler. It is trace-only and does not write registers/errno.
func (c *Context) TraceSyscall(num uint64, args [6]uint64, ret int64) {
	c.traceSyscall(num, args, ret)
}

// Dispatch reads the syscall number + args from the backend, runs the handler,
// and writes the result to x0. Register it via Backend.HookInterrupt.
func (c *Context) Dispatch() {
	num, _ := c.B.RegRead(emu.RegX8)
	var args [6]uint64
	for i, r := range []emu.Reg{emu.RegX0, emu.RegX1, emu.RegX2, emu.RegX3, emu.RegX4, emu.RegX5} {
		args[i], _ = c.B.RegRead(r)
	}
	h, ok := table[num]
	var ret int64
	if !ok || h == nil {
		if c.Verbose {
			fmt.Printf("[syscall] UNIMPLEMENTED #%d (%s) args=%v\n", num, Names[num], args)
		}
		ret = -ENOSYS
	} else {
		ret = h(c, args)
	}
	c.setErrnoFromRet(ret)
	c.B.RegWrite(emu.RegX0, uint64(ret))
	c.traceSyscall(num, args, ret)
}

func (c *Context) setErrnoFromRet(ret int64) {
	if ret < 0 {
		c.setErrno(int(-ret))
	} else if strings.EqualFold(strings.TrimSpace(os.Getenv("GONIDBG_CLEAR_ERRNO_ON_SUCCESS")), "true") {
		c.setErrno(0)
	}
}

func (c *Context) setErrno(errno int) {
	if c.ErrnoAddr == 0 {
		return
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(errno))
	_ = c.B.MemWrite(c.ErrnoAddr, b[:])
}

func errnoFromError(err error, fallback int) int {
	if err == nil {
		return 0
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		var errno syscall.Errno
		if errors.As(pathErr.Err, &errno) && errno != 0 {
			return int(errno)
		}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno != 0 {
		return int(errno)
	}
	return fallback
}

const mapFixed = 0x10
const mapPrivate = 0x02

func sysMmap(c *Context, a [6]uint64) int64 {
	// addr, length, prot, flags, fd, offset
	hint := a[0]
	length := pageUp(a[1])
	prot := int(a[2])
	flags := a[3]
	offset := a[5]
	if offset%memory.PageSize != 0 {
		return -EINVAL
	}
	if flags&mapPrivate == 0 {
		return -EINVAL
	}
	var addr uint64
	if flags&mapFixed != 0 && hint != 0 {
		addr = hint &^ 0xfff
		c.Mem.Munmap(addr, length) // drop any prior mapping under MAP_FIXED
		_ = c.Mem.Map(addr, length, prot, "mmap-fixed")
		c.B.MemUnmap(addr, length)
	} else {
		addr = c.Mem.Mmap(length, prot, "mmap")
	}
	if err := c.B.MemMap(addr, length, prot|emu.ProtRead); err != nil {
		return -ENOSYS
	}
	return int64(addr)
}

func sysMadvise(c *Context, a [6]uint64) int64 {
	addr := a[0]
	advice := a[2]
	if advice > 5 || addr%memory.PageSize != 0 {
		return -EINVAL
	}
	return 0
}

// sysWrite/sysWritev capture the .so's own log output (it logs to fd 1/2 and
// to logd before bailing) — invaluable for seeing why it exits.
func sysWrite(c *Context, a [6]uint64) int64 {
	fd, buf, n := a[0], a[1], a[2]
	// writable file fd -> store into the overlay
	if f := c.fdTable()[int32(fd)]; f != nil && f.writable {
		d, err := c.B.MemRead(buf, n)
		if err != nil {
			return -EBADF
		}
		w := c.wstore()
		cur := w[f.path]
		end := f.pos + int64(len(d))
		if int64(len(cur)) < end {
			nb := make([]byte, end)
			copy(nb, cur)
			cur = nb
		}
		copy(cur[f.pos:end], d)
		w[f.path] = cur
		f.pos = end
		return int64(len(d))
	}
	// otherwise it's stdout/stderr/log -> surface it only when tracing
	if c.Verbose && n > 0 && n < 0x10000 {
		if d, err := c.B.MemRead(buf, n); err == nil {
			fmt.Printf("[write fd=%d] %s\n", fd, string(d))
		}
	}
	return int64(n)
}

func sysWritev(c *Context, a [6]uint64) int64 {
	fd, iov, cnt := a[0], a[1], a[2]
	wf := c.fdTable()[int32(fd)]
	total := int64(0)
	for i := uint64(0); i < cnt && i < 64; i++ {
		ent, err := c.B.MemRead(iov+i*16, 16)
		if err != nil {
			break
		}
		base := binary.LittleEndian.Uint64(ent[0:])
		ln := binary.LittleEndian.Uint64(ent[8:])
		if ln == 0 || ln >= 0x10000 {
			continue
		}
		d, err := c.B.MemRead(base, ln)
		if err != nil {
			continue
		}
		if wf != nil && wf.writable { // append to the writable file overlay
			w := c.wstore()
			w[wf.path] = append(w[wf.path], d...)
			wf.pos += int64(len(d))
		} else if c.Verbose {
			fmt.Printf("[writev fd=%d] %s\n", fd, string(d))
		}
		total += int64(ln)
	}
	return total
}

// readCStr reads a NUL-terminated guest string (for path args).
func (c *Context) readCStr(addr uint64) string {
	var out []byte
	for i := 0; i < 4096; i++ {
		b, err := c.B.MemRead(addr+uint64(len(out)), 1)
		if err != nil || b[0] == 0 {
			break
		}
		out = append(out, b[0])
	}
	return string(out)
}

// open flags (asm-generic).
const (
	oWRONLY = 0x1
	oRDWR   = 0x2
	oCREAT  = 0x40
	oTRUNC  = 0x200
	oAPPEND = 0x400
)

func (c *Context) wstore() map[string][]byte {
	if c.wfiles == nil {
		c.wfiles = map[string][]byte{}
	}
	return c.wfiles
}

func sysOpenat(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	flags := a[2]
	t := c.fdTable()
	fd := c.allocFd()

	if flags&(oWRONLY|oRDWR|oCREAT) != 0 { // writable
		data, err := c.VFS.Read(path)
		if err != nil {
			errno := errnoFromError(err, ENOENT)
			if c.Verbose {
				fmt.Printf("[openat:w] %q -> errno=%d\n", path, errno)
			}
			return -int64(errno)
		}
		if flags&oCREAT != 0 && flags&oTRUNC == 0 && !strings.HasPrefix(path, "/data/") {
			if c.Verbose {
				fmt.Printf("[openat:w] %q -> EEXIST\n", path)
			}
			return -EEXIST
		}
		w := c.wstore()
		if _, ok := w[path]; !ok || flags&oTRUNC != 0 {
			if flags&oTRUNC != 0 {
				w[path] = nil
			} else {
				w[path] = append([]byte(nil), data...)
			}
		}
		of := &openFile{path: path, writable: true}
		if flags&oAPPEND != 0 {
			of.pos = int64(len(w[path]))
		}
		t[fd] = of
		if c.Verbose {
			fmt.Printf("[openat:w] %q -> fd=%d\n", path, fd)
		}
		return int64(fd)
	}

	if entries, ok, err := c.VFS.ReadDir(path); ok {
		if err != nil {
			if c.Verbose {
				fmt.Printf("[openat] %q -> dir error: %v\n", path, err)
			}
			return -ENOENT
		}
		t[fd] = &openFile{path: path, dir: true, entries: entries}
		if c.Verbose {
			fmt.Printf("[openat] %q -> fd=%d (dir entries=%d)\n", path, fd, len(entries))
		}
		return int64(fd)
	}

	data, err := c.VFS.Read(path)
	if err != nil {
		if w, ok := c.wstore()[path]; ok { // previously written file
			data = w
		} else {
			errno := errnoFromError(err, ENOENT)
			if c.Verbose {
				fmt.Printf("[openat] %q -> errno=%d\n", path, errno)
			}
			return -int64(errno)
		}
	}
	t[fd] = &openFile{path: path, data: data}
	if c.Verbose {
		fmt.Printf("[openat] %q -> fd=%d (%d bytes)\n", path, fd, len(data))
	}
	return int64(fd)
}

func (c *Context) fileData(f *openFile) []byte {
	if f.writable {
		return c.wstore()[f.path]
	}
	return f.data
}

func sysRead(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	before := f.pos
	if f.chardev {
		c.traceRead(f, a[0], a[1], a[2], before, 0)
		return 0
	}
	data := c.fileData(f)
	n := int64(a[2])
	if rem := int64(len(data)) - f.pos; n > rem {
		n = rem
	}
	if n <= 0 {
		c.traceRead(f, a[0], a[1], a[2], before, 0)
		return 0
	}
	c.B.MemWrite(a[1], data[f.pos:f.pos+n])
	f.pos += n
	c.traceRead(f, a[0], a[1], a[2], before, n)
	return n
}

func sysClose(c *Context, a [6]uint64) int64 {
	delete(c.fdTable(), int32(a[0]))
	return 0
}

func sysMkdirat(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	if c.VFS != nil && c.VFS.IsDir(path) {
		if c.Verbose {
			fmt.Printf("[mkdirat] %q -> EEXIST\n", path)
		}
		return -EEXIST
	}
	if c.dirs == nil {
		c.dirs = map[string]bool{}
	}
	c.dirs[path] = true
	if c.Verbose {
		fmt.Printf("[mkdirat] %q -> 0\n", path)
	}
	return 0
}

func sysRenameat(c *Context, a [6]uint64) int64 {
	oldPath := c.readCStr(a[1])
	newPath := c.readCStr(a[3])
	if a[1] != 0 && a[1] == a[3] {
		c.renameProbePtr = a[1]
		c.renameProbePath = oldPath
	} else if oldPath != "" && oldPath == newPath {
		c.renameProbePath = oldPath
	}
	return -ENOENT
}

func sysUnlinkat(c *Context, _ [6]uint64) int64 {
	return -ENOENT
}

func sysLseek(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	off, whence := int64(a[1]), a[2]
	switch whence {
	case 0: // SEEK_SET
		f.pos = off
	case 1: // SEEK_CUR
		f.pos += off
	case 2: // SEEK_END
		f.pos = int64(len(c.fileData(f))) + off
	}
	return f.pos
}

func sysFaccessat(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	if c.VFS.Exists(path) || c.dirs[path] {
		return 0
	}
	if _, ok := c.wstore()[path]; ok {
		return 0
	}
	return -ENOENT
}

// writeStat fills a Linux arm64 `struct stat` (128 bytes).
func writeStat(c *Context, addr uint64, size int64, isDir bool) {
	var st [128]byte
	mode := uint32(0x81a4) // S_IFREG|0644
	if isDir {
		mode = 0x41ed // S_IFDIR|0755
	}
	binary.LittleEndian.PutUint32(st[16:], mode)                   // st_mode
	binary.LittleEndian.PutUint64(st[48:], uint64(size))           // st_size
	binary.LittleEndian.PutUint32(st[56:], 0x1000)                 // st_blksize
	binary.LittleEndian.PutUint64(st[64:], uint64((size+511)/512)) // st_blocks
	c.B.MemWrite(addr, st[:])
}

func sysFstat(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.dir {
		writeStat(c, a[1], 4096, true)
		return 0
	}
	if f.chardev {
		writeStat(c, a[1], 0, false)
		return 0
	}
	writeStat(c, a[1], int64(len(c.fileData(f))), false)
	return 0
}

func sysNewfstatat(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	if c.dirs[path] || c.VFS.IsDir(path) {
		writeStat(c, a[2], 4096, true)
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> dir\n", path)
		}
		return 0
	}
	if (c.renameProbePtr != 0 && a[1] == c.renameProbePtr) || (c.renameProbePath != "" && (path == c.renameProbePath || path == "")) {
		writeStat(c, a[2], 0, false)
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> rename probe placeholder\n", path)
		}
		return 0
	}
	var size int64 = -1
	if data, err := c.VFS.Read(path); err == nil {
		size = int64(len(data))
	} else if w, ok := c.wstore()[path]; ok {
		size = int64(len(w))
	} else if err != nil {
		errno := errnoFromError(err, ENOENT)
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> errno=%d\n", path, errno)
		}
		return -int64(errno)
	}
	if size < 0 {
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> ENOENT\n", path)
		}
		return -ENOENT
	}
	writeStat(c, a[2], size, false)
	if c.Verbose {
		fmt.Printf("[newfstatat] %q -> size=%d\n", path, size)
	}
	return 0
}

func sysFutex(c *Context, a [6]uint64) int64 {
	op := a[1] & 0x7f
	if c.Verbose {
		name := map[uint64]string{0: "WAIT", 1: "WAKE", 9: "WAKE_OP", 6: "WAIT_BITSET", 7: "WAKE_BITSET"}[op]
		fmt.Printf("[futex] uaddr=0x%x op=%d(%s) val=%d\n", a[0], op, name, a[2])
	}
	return 0
}

func sysNanosleep(c *Context, a [6]uint64) int64 {
	req := a[0]
	if req != 0 {
		if b, err := c.B.MemRead(req, 16); err == nil && len(b) >= 16 {
			sec := int64(binary.LittleEndian.Uint64(b[0:8]))
			nsec := int64(binary.LittleEndian.Uint64(b[8:16]))
			if sec >= 0 && nsec >= 0 {
				d := time.Duration(sec)*time.Second + time.Duration(nsec)
				if d > 0 {
					if d > 250*time.Millisecond {
						d = 250 * time.Millisecond
					}
					time.Sleep(d)
				}
			}
		}
	}
	return 0
}

func sysSocket(c *Context, _ [6]uint64) int64 {
	fd := c.allocFd()
	c.fdTable()[fd] = &openFile{path: "socket", chardev: true}
	return int64(fd)
}

func sysConnect(c *Context, a [6]uint64) int64 {
	if c.fdTable()[int32(a[0])] == nil {
		return -EBADF
	}
	return -EPERM
}

func sysExit(c *Context, a [6]uint64) int64 {
	c.Exited = true
	c.ExitCode = int(int32(a[0]))
	if c.Verbose {
		fmt.Printf("[syscall] exit_group(%d) - guest requested exit; stopping\n", c.ExitCode)
	}
	_ = c.B.Stop()
	return 0
}

func sysBrk(c *Context, a [6]uint64) int64 {
	if c.brkCur == 0 {
		c.brkCur = BrkBase
	}
	want := a[0]
	if want == 0 || want < BrkBase {
		return int64(c.brkCur)
	}
	if hi, lo := pageUp(want), pageUp(c.brkCur); hi > lo {
		if err := c.B.MemMap(lo, hi-lo, emu.ProtRead|emu.ProtWrite); err != nil {
			return int64(c.brkCur)
		}
	}
	c.brkCur = want
	return int64(want)
}

// nowTime returns the host clock, or an Epoch-based monotonic guest clock if
// one was set. Pinning to an exact constant freezes native sleep loops; KQ's
// clock still advances while starting from a deterministic-ish base.
func (c *Context) nowTime() time.Time {
	if c.Epoch != 0 {
		if c.timeStart.IsZero() {
			c.timeStart = time.Now()
		}
		return time.Unix(c.Epoch, 0).Add(time.Since(c.timeStart))
	}
	return time.Now()
}

func sysClockGettime(c *Context, a [6]uint64) int64 {
	now := c.nowTime()
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:], uint64(now.Unix()))
	binary.LittleEndian.PutUint64(b[8:], uint64(now.Nanosecond()))
	c.B.MemWrite(a[1], b[:])
	return 0
}

func sysGettimeofday(c *Context, a [6]uint64) int64 {
	now := c.nowTime()
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:], uint64(now.Unix()))
	binary.LittleEndian.PutUint64(b[8:], uint64(now.Nanosecond()/1000)) // usec
	c.B.MemWrite(a[0], b[:])
	return 0
}

// sysGetrandom fills the buffer with a deterministic-ish stream (good enough for
// emulation; not cryptographically meaningful here).
func sysGetrandom(c *Context, a [6]uint64) int64 {
	n := a[1]
	buf := make([]byte, n)
	seed := byte(a[0] ^ n)
	for i := range buf {
		seed = seed*31 + 7
		buf[i] = seed
	}
	c.B.MemWrite(a[0], buf)
	return int64(n)
}

func sysMunmap(c *Context, a [6]uint64) int64 {
	c.Mem.Munmap(a[0], a[1])
	c.B.MemUnmap(a[0], pageUp(a[1]))
	return 0
}

func sysMprotect(c *Context, a [6]uint64) int64 {
	// Page-granular protect on the backend; mem.Space bookkeeping is best-effort
	// (bionic protects sub-ranges of larger mappings, e.g. thread stack guards).
	addr := a[0]
	size := a[1]
	prot := int(a[2])
	if region, ok := c.Mem.Find(addr); ok && isModuleRegion(region) && prot&emu.ProtExec == 0 {
		return -EINVAL
	}
	_ = c.Mem.Protect(addr, size, prot)
	if err := c.B.MemProtect(addr&^0xfff, pageUp(size), prot); err != nil {
		return -EPERM
	}
	return 0
}

func isModuleRegion(region memory.Region) bool {
	switch region.Desc {
	case "alloc", "mmap", "mmap-fixed", "[stack]", "[tls]":
		return false
	}
	return region.Desc != ""
}

func todo(name string) Handler {
	return func(c *Context, _ [6]uint64) int64 {
		if c.Verbose {
			fmt.Printf("[syscall] TODO %s -> stub 0\n", name)
		}
		return 0 // optimistic stub; replace with a real impl when it matters
	}
}

func pageUp(x uint64) uint64 { return (x + 0xfff) &^ 0xfff }

// sysUname fills `struct utsname` (6 × 65-byte NUL-padded fields) with Android-ish
// values so libc's uname()-based checks succeed.
func sysUname(c *Context, a [6]uint64) int64 {
	var buf [6 * 65]byte
	set := func(i int, s string) { copy(buf[i*65:i*65+64], s) }
	set(0, "Linux")
	set(1, "localhost")
	set(2, "4.14.117-gonidbg")
	set(3, "#1 SMP PREEMPT")
	set(4, "aarch64")
	set(5, "localdomain")
	c.B.MemWrite(a[0], buf[:])
	return 0
}

// sysSysinfo fills a plausible `struct sysinfo` (LP64 layout) — enough RAM/uptime
// for libc heuristics; not real host stats.
func sysSysinfo(c *Context, a [6]uint64) int64 {
	var st [128]byte
	put := func(off int, v uint64) { binary.LittleEndian.PutUint64(st[off:], v) }
	put(0, 1000)                               // uptime (s)
	put(32, 4*1024*1024*1024)                  // totalram
	put(40, 2*1024*1024*1024)                  // freeram
	binary.LittleEndian.PutUint16(st[80:], 64) // procs
	binary.LittleEndian.PutUint32(st[104:], 1) // mem_unit (bytes)
	c.B.MemWrite(a[0], st[:])
	return 0
}

// sysReadlinkat resolves the handful of /proc symlinks libc reads at startup.
func sysReadlinkat(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	var target string
	switch path {
	case "/proc/self/exe":
		target = "/system/bin/app_process64"
	case "/proc/self/cwd":
		target = "/"
	default:
		if c.Verbose {
			fmt.Printf("[readlinkat] %q -> ENOENT\n", path)
		}
		return -ENOENT
	}
	n := uint64(len(target))
	if n > a[3] {
		n = a[3]
	}
	c.B.MemWrite(a[2], []byte(target)[:n])
	return int64(n)
}

func sysGetdents64(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if !f.dir {
		return -EINVAL
	}
	data := encodeDirents64(f.entries)
	if f.pos >= int64(len(data)) {
		if c.Verbose {
			fmt.Printf("[getdents64] %q -> EOF\n", f.path)
		}
		return 0
	}
	limit := int(a[2])
	if limit <= 0 {
		return 0
	}
	remaining := data[f.pos:]
	n := len(remaining)
	if n >= limit {
		n = lastCompleteDirentLength(remaining, limit)
	}
	if n <= 0 {
		if c.Verbose {
			fmt.Printf("[getdents64] %q -> EINVAL limit=%d first=%d\n", f.path, limit, len(data))
		}
		return -EINVAL
	}
	c.B.MemWrite(a[1], remaining[:n])
	f.pos += int64(n)
	if c.Verbose {
		fmt.Printf("[getdents64] %q -> %d/%d bytes\n", f.path, n, len(data))
	}
	return int64(n)
}

func encodeDirents64(entries []vfs.DirEntry) []byte {
	all := make([]vfs.DirEntry, 0, len(entries)+2)
	all = append(all, vfs.DirEntry{Name: ".", Dir: true}, vfs.DirEntry{Name: "..", Dir: true})
	all = append(all, entries...)
	var out []byte
	for _, entry := range all {
		name := []byte(entry.Name)
		reclen := uint16((24 + len(name) + 7) &^ 7)
		start := len(out)
		out = append(out, make([]byte, reclen)...)
		binary.LittleEndian.PutUint64(out[start:], 0)
		binary.LittleEndian.PutUint64(out[start+8:], 0)
		binary.LittleEndian.PutUint16(out[start+16:], reclen)
		if entry.Dir {
			out[start+18] = 4 // DT_DIR
		} else {
			out[start+18] = 8 // DT_REG
		}
		copy(out[start+19:], name)
	}
	return out
}

func lastCompleteDirentLength(data []byte, limit int) int {
	var used int
	for used+19 <= len(data) && used+19 <= limit {
		reclen := int(binary.LittleEndian.Uint16(data[used+16:]))
		if reclen <= 0 || used+reclen > len(data) || used+reclen > limit {
			break
		}
		used += reclen
	}
	return used
}

// sysGetcwd writes the current working directory (root) including the NUL.
func sysGetcwd(c *Context, a [6]uint64) int64 {
	cwd := []byte("/\x00")
	if uint64(len(cwd)) > a[1] {
		return -ERANGE
	}
	c.B.MemWrite(a[0], cwd)
	return int64(len(cwd))
}

// sysPrlimit64 returns sensible RLIMITs (stack 8 MiB, files 1024, else infinity).
func sysPrlimit64(c *Context, a [6]uint64) int64 {
	if old := a[3]; old != 0 {
		cur, max := ^uint64(0), ^uint64(0) // RLIM_INFINITY
		switch a[1] {
		case 3: // RLIMIT_STACK
			cur, max = 8*1024*1024, 8*1024*1024
		case 7: // RLIMIT_NOFILE
			cur, max = 1024, 4096
		}
		var b [16]byte
		binary.LittleEndian.PutUint64(b[0:], cur)
		binary.LittleEndian.PutUint64(b[8:], max)
		c.B.MemWrite(old, b[:])
	}
	return 0
}

// sysIoctl is a permissive no-op (success); the sign path issues no meaningful
// ioctls. Logged under -v so a load-bearing one is noticeable.
func sysIoctl(c *Context, a [6]uint64) int64 {
	if c.Verbose {
		fmt.Printf("[ioctl] fd=%d req=0x%x -> 0\n", a[0], a[1])
	}
	return 0
}

// sysSchedGetaffinity reports up to 8 online CPUs and returns the mask byte count.
func sysSchedGetaffinity(c *Context, a [6]uint64) int64 {
	n := a[1] // cpusetsize
	if n == 0 {
		return -EINVAL
	}
	if n > 8 {
		n = 8
	}
	mask := make([]byte, n)
	mask[0] = 0xFF // CPUs 0..7 online
	c.B.MemWrite(a[2], mask)
	return int64(n)
}

// sysStatx fills a minimal `struct statx` (like newfstatat, statx ABI).
func sysStatx(c *Context, a [6]uint64) int64 {
	path := c.readCStr(a[1])
	var size int64 = -1
	isDir := c.dirs[path]
	switch {
	case isDir:
		size = 4096
	default:
		if data, err := c.VFS.Read(path); err == nil {
			size = int64(len(data))
		} else if w, ok := c.wstore()[path]; ok {
			size = int64(len(w))
		} else if err != nil {
			errno := errnoFromError(err, ENOENT)
			if c.Verbose {
				fmt.Printf("[statx] %q -> errno=%d\n", path, errno)
			}
			return -int64(errno)
		}
	}
	if size < 0 {
		if c.Verbose {
			fmt.Printf("[statx] %q -> ENOENT\n", path)
		}
		return -ENOENT
	}
	var st [256]byte
	mode := uint16(0x81a4) // S_IFREG|0644
	if isDir {
		mode = 0x41ed // S_IFDIR|0755
	}
	binary.LittleEndian.PutUint32(st[0:], 0x7ff)                   // stx_mask (basic)
	binary.LittleEndian.PutUint32(st[4:], 0x1000)                  // stx_blksize
	binary.LittleEndian.PutUint32(st[16:], 1)                      // stx_nlink
	binary.LittleEndian.PutUint16(st[28:], mode)                   // stx_mode
	binary.LittleEndian.PutUint64(st[40:], uint64(size))           // stx_size
	binary.LittleEndian.PutUint64(st[48:], uint64((size+511)/512)) // stx_blocks
	c.B.MemWrite(a[4], st[:])
	return 0
}
