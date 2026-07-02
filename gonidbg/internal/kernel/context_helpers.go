package kernel

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"os"
	"strings"
	"syscall"
)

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

func (c *Context) TraceSyscall(num uint64, args [6]uint64, ret int64) {
	c.traceSyscall(num, args, ret)
}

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
