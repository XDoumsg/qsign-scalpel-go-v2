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
	"time"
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
	limit, _ := c.ResourceLimit(RLimitNoFile)
	for fd := int32(0); fd >= 0 && uint64(fd) < limit.Soft; fd++ {
		if _, used := t[fd]; !used {
			c.nextFd = fd + 1
			return fd
		}
	}
	return -1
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

// traceReadEnabled reports whether read tracing produced a sink. It resolves the
// lazily created trace file once, so the hot read path can skip building trace
// arguments entirely instead of formatting them for a nil writer.
func traceReadEnabled() bool { return readTrace() != nil }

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
		c.reportMissingSyscall(num, args)
		ret = -ENOSYS
	} else {
		ret = h(c, args)
	}
	c.setErrnoFromRet(ret)
	c.B.RegWrite(emu.RegX0, uint64(ret))
	c.traceSyscall(num, args, ret)
}

func (c *Context) reportMissingSyscall(num uint64, args [6]uint64) {
	w := c.ErrorWriter
	if w == nil {
		w = os.Stderr
	}
	name := Names[num]
	if name == "" {
		name = fmt.Sprintf("sys_%d", num)
	}
	pc, _ := c.B.RegRead(emu.RegPC)
	lr, _ := c.B.RegRead(emu.RegLR)
	fmt.Fprintf(w,
		"[syscall] ERROR unimplemented nr=%d name=%s args=[0x%x,0x%x,0x%x,0x%x,0x%x,0x%x] pc=0x%x lr=0x%x\n",
		num, name, args[0], args[1], args[2], args[3], args[4], args[5], pc, lr)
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
	if a[1] == 0 {
		return -EINVAL
	}
	if a[1] > ^uint64(0)-(memory.PageSize-1) {
		return -12
	}
	length := pageUp(a[1])
	if a[2]&^uint64(7) != 0 {
		return -EINVAL
	}
	prot := int(a[2])
	flags := a[3]
	offset := a[5]
	if offset%memory.PageSize != 0 {
		return -EINVAL
	}
	// MAP_PRIVATE and MAP_SHARED are both supported, and the two sharing bits are
	// mutually exclusive: MAP_SHARED alone, MAP_PRIVATE alone, or
	// MAP_SHARED_VALIDATE (the two bits together). Anything else is invalid.
	sharing := flags & 0x03
	switch sharing {
	case mapPrivate, mapShared, mapSharedValidate:
	default:
		return -EINVAL
	}
	shared := sharing != mapPrivate
	if shared && flags&0x20 != 0 {
		// Anonymous shared memory has no file to write back to. Backing it with
		// an alias is implementable, but nothing here needs it yet, so refuse
		// rather than silently treating it as private.
		return -EINVAL
	}
	var contents []byte
	var backing *openFile
	if flags&0x20 == 0 { // MAP_ANONYMOUS ignores fd; file mappings must resolve it.
		f := c.fdTable()[int32(a[4])]
		if f == nil {
			return -EBADF
		}
		if f.dir || f.pipe != nil || f.chardev {
			return -19 // ENODEV
		}
		// Keep every offset in a retained/split mapping representable. Check
		// before MAP_FIXED can unmap an existing range.
		if offset > ^uint64(0)-length {
			return -75 // EOVERFLOW
		}
		backing = f
		contents = c.fileData(f)
	}
	desc := "mmap"
	if flags&0x20 != 0 {
		desc = "mmap-anonymous"
	}
	var addr uint64
	if flags&mapFixed != 0 {
		if hint%memory.PageSize != 0 {
			return -EINVAL
		}
		if hint+length < hint {
			return -12
		}
		addr = hint
		if !c.addressSpaceAllows(length, addr, length) {
			return -12
		}
		if result := sysMunmap(c, [6]uint64{addr, length}); result != 0 {
			return result
		}
		if err := c.Mem.Map(addr, length, prot, desc); err != nil {
			return -12
		}
	} else {
		if !c.addressSpaceAllows(length, 0, 0) {
			return -12
		}
		var err error
		addr, err = c.Mem.MmapChecked(length, prot, desc)
		if err != nil {
			return -12
		}
	}
	if shared {
		// Real MAP_SHARED: the guest range is aliased onto a shared host buffer
		// rather than given a private copy, so every mapping of this file region
		// observes the same bytes and the buffer can be flushed back to the file.
		aliasB, ok := c.B.(emu.AliasBackend)
		if !ok {
			c.Mem.Munmap(addr, length)
			return -EINVAL // ENODEV-like refusal: cannot honor shared semantics
		}
		obj := c.sharedFor(backing, offset, length)
		if obj == nil {
			var err error
			obj, err = c.newSharedObject(backing, offset, length)
			if err != nil {
				c.Mem.Munmap(addr, length)
				return -12
			}
		}
		bufOff := offset - obj.offset
		if err := aliasB.MemMapAlias(addr, obj.buf, bufOff, length, prot); err != nil {
			c.Mem.Munmap(addr, length)
			return -12
		}
		writable := prot&2 != 0
		obj.maps = append(obj.maps, sharedMapping{
			addr: addr, size: length, bufOff: bufOff, writable: writable,
		})
		// A writable mapping may be modified at any time, so its object must be
		// flushed when the last mapping goes away. A read-only mapping cannot
		// change bytes, so it never makes the object flushable.
		if writable {
			obj.pending++
		}
		return int64(addr)
	}
	if err := c.B.MemMap(addr, length, prot); err != nil {
		c.Mem.Munmap(addr, length)
		return -12
	}
	if offset < uint64(len(contents)) {
		n := uint64(len(contents)) - offset
		if n > length {
			n = length
		}
		if err := c.B.MemWrite(addr, contents[offset:offset+n]); err != nil {
			if c.B.MemUnmap(addr, length) == nil {
				c.Mem.Munmap(addr, length)
			}
			return -EFAULT
		}
	}
	if backing != nil {
		c.fileMappings = append(c.fileMappings, privateFileMapping{addr: addr, end: addr + length, offset: offset, file: backing})
	}
	return int64(addr)
}

func sysMadvise(c *Context, a [6]uint64) int64 {
	addr := a[0]
	advice := a[2]
	if advice > 4 || addr%memory.PageSize != 0 {
		// Linux advice 5 is not defined. DONTNEED content semantics remain
		// limited by the eager mapping model; validate its range here too.
		return -EINVAL
	}
	length := a[1]
	if length == 0 {
		return 0
	}
	if length > ^uint64(0)-(memory.PageSize-1) {
		return -EINVAL
	}
	if !mappedRange(c, addr, pageUp(length), 0) {
		return -12 // ENOMEM, including holes and address wraparound
	}
	if advice == 4 { // MADV_DONTNEED: eager zero-fill for anonymous private mmap.
		end := addr + pageUp(length)
		for pos := addr; pos < end; pos += memory.PageSize {
			r, _ := c.Mem.Find(pos)
			if r.Desc != "mmap-anonymous" && c.fileBacking(pos) == nil {
				return -EINVAL
			}
		}
		for pos := addr; pos < end; pos += memory.PageSize {
			var page [memory.PageSize]byte
			if m := c.fileBacking(pos); m != nil {
				data := c.fileData(m.file)
				delta := pos - m.addr
				if m.offset <= ^uint64(0)-delta {
					off := m.offset + delta
					if off < uint64(len(data)) {
						copy(page[:], data[off:])
					}
				}
			}
			if err := c.B.MemWrite(pos, page[:]); err != nil {
				// Earlier pages (or part of this write) may already have
				// changed. Invalidate translated code on failure too.
				_ = c.B.FlushCache()
				return -EFAULT
			}
		}
		// Only [addr, addr+pageUp(length)) was rewritten, so invalidate exactly
		// that span. Dropping every compiled block instead would force the whole
		// image to be re-translated, which dwarfs the cost of the write itself.
		// Backends without range invalidation fall back to the full flush.
		if fr, ok := c.B.(emu.RangeCacheFlusher); ok {
			if err := fr.FlushCacheRange(addr, pageUp(length)); err != nil {
				return -EFAULT
			}
		} else if err := c.B.FlushCache(); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func sysWrite(c *Context, a [6]uint64) int64 {
	fd, buf, n := a[0], a[1], a[2]
	f := c.fdTable()[int32(fd)]
	if f == nil {
		return -EBADF
	}
	if f.dir {
		return -EBADF
	}
	if n != 0 && !mappedRange(c, buf, n, emu.ProtRead) {
		return -EFAULT
	}
	if f := c.fdTable()[int32(fd)]; f != nil && f.pipe != nil {
		return c.writePipe(f, buf, n)
	}
	// writable file fd -> store into the overlay
	if f := c.fdTable()[int32(fd)]; f != nil && f.writable {
		d, err := c.B.MemRead(buf, n)
		if err != nil || uint64(len(d)) != n {
			return -EFAULT
		}
		cur := c.fileData(f)
		end := f.pos + int64(len(d))
		if f.pos < 0 || end < f.pos {
			return -EINVAL
		}
		if int64(len(cur)) < end {
			nb := make([]byte, end)
			copy(nb, cur)
			cur = nb
		}
		copy(cur[f.pos:end], d)
		c.replaceFileData(f, cur)
		f.pos = end
		return int64(len(d))
	}
	if !f.chardev {
		return -EBADF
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
	f := c.fdTable()[int32(fd)]
	if f == nil || f.dir || (!f.writable && !f.chardev && f.pipe == nil) {
		return -EBADF
	}
	if cnt > 1024 {
		return -EINVAL
	}
	if cnt == 0 {
		return 0
	}
	if !mappedRange(c, iov, cnt*16, emu.ProtRead) {
		return -EFAULT
	}
	entries, err := c.B.MemRead(iov, cnt*16)
	if err != nil || uint64(len(entries)) != cnt*16 {
		return -EFAULT
	}
	var requested uint64
	for i := uint64(0); i < cnt; i++ {
		n := binary.LittleEndian.Uint64(entries[i*16+8:])
		if n > uint64(1<<63-1)-requested {
			return -EINVAL
		}
		requested += n
	}
	var total int64
	for i := uint64(0); i < cnt; i++ {
		base := binary.LittleEndian.Uint64(entries[i*16:])
		n := binary.LittleEndian.Uint64(entries[i*16+8:])
		if n == 0 {
			continue
		}
		wrote := sysWrite(c, [6]uint64{fd, base, n})
		if wrote < 0 {
			if total == 0 {
				return wrote
			}
			return total
		}
		total += wrote
		if uint64(wrote) < n {
			break
		}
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
	path, pathErr := c.filePathAt(a[0], c.readCStr(a[1]))
	if pathErr != 0 {
		return pathErr
	}
	flags := a[2]
	t := c.fdTable()
	fd := c.allocFd()
	if fd < 0 {
		return -24
	} // EMFILE, before O_CREAT/O_TRUNC side effects.

	if isRandomDevice(path) && flags&oWRONLY == 0 {
		t[fd] = &openFile{path: path, chardev: true}
		return int64(fd)
	}

	dir, dirErr := c.directory(path)
	if dirErr != nil && errnoFromError(dirErr, ENOENT) != ENOENT {
		return -int64(errnoFromError(dirErr, ENOENT))
	}
	if dir != nil && flags&(oWRONLY|oRDWR|oCREAT|oTRUNC) != 0 {
		if flags&oCREAT != 0 && flags&0x80 != 0 {
			return -EEXIST
		}
		return -21
	}
	if flags&0x10000 != 0 && dir == nil { // O_DIRECTORY
		if _, _, err := c.resolveFile(path); err != nil {
			return -int64(errnoFromError(err, ENOENT))
		}
		return -20
	}
	if e := c.namespaceParentError(path); e != 0 {
		return e
	}
	if flags&(oWRONLY|oRDWR|oCREAT) != 0 { // writable
		object, data, err := c.resolveFile(path)
		if err != nil {
			errno := errnoFromError(err, ENOENT)
			if errno != ENOENT || flags&oCREAT == 0 {
				return -int64(errno)
			}
			object = c.newFileObject(path, nil)
			object.relocated = true
		} else if flags&oCREAT != 0 && flags&0x80 != 0 { // O_EXCL
			return -EEXIST
		}
		of := &openFile{path: path, object: object, writable: flags&3 != 0}
		if flags&oTRUNC != 0 {
			data = nil
		}
		c.replaceFileData(of, append([]byte(nil), data...))
		if flags&oAPPEND != 0 {
			of.pos = int64(len(data))
		}
		t[fd] = of
		if c.Verbose {
			fmt.Printf("[openat:w] %q -> fd=%d\n", path, fd)
		}
		return int64(fd)
	}

	if dir, dirErr := c.directory(path); dirErr == nil && dir != nil {
		entries, err := c.directoryEntries(dir)
		if err != nil {
			return -int64(errnoFromError(err, ENOENT))
		}
		t[fd] = &openFile{path: path, object: dir, dir: true, entries: entries}
		if c.Verbose {
			fmt.Printf("[openat] %q -> fd=%d (dir entries=%d)\n", path, fd, len(entries))
		}
		return int64(fd)
	}

	object, data, err := c.resolveFile(path)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	t[fd] = &openFile{path: path, object: object, data: append([]byte(nil), data...), snapshot: dynamicFile(path)}
	if c.Verbose {
		fmt.Printf("[openat] %q -> fd=%d (%d bytes)\n", path, fd, len(data))
	}
	return int64(fd)
}

func (c *Context) fileData(f *openFile) []byte {
	if f.object != nil && !f.snapshot {
		return f.object.data
	}
	if f.writable {
		return c.wstore()[f.path]
	}
	return f.data
}

// sysRead is on the hottest guest path: a guest that streams a large library
// issues thousands of small reads, so the ordering below matters. The common
// case is a regular snapshot file read into a writable guest buffer, and it is
// checked before the rarer transports. The trace hook is skipped entirely unless
// tracing was actually enabled, because it would otherwise format arguments for
// every read in the process.
func sysRead(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	tracing := traceReadEnabled()
	if f.dir {
		return -21 // EISDIR
	}
	if f.socket != nil {
		if a[2] == 0 {
			return 0
		}
		return -EAGAIN // no modeled peer; absence of data is not EOF
	}
	before := f.pos
	if f.chardev || f.pipe != nil {
		if n, ok := readRandomDevice(c, f, a[1], a[2]); ok {
			return n
		}
		if f.pipe != nil {
			return c.readPipe(f, a[1], a[2], before)
		}
		if tracing {
			c.traceRead(f, a[0], a[1], a[2], before, 0)
		}
		return 0
	}
	data := c.fileData(f)
	if f.pos < 0 {
		return -EINVAL
	}
	n := int64(len(data)) - f.pos
	if n <= 0 {
		if tracing {
			c.traceRead(f, a[0], a[1], a[2], before, 0)
		}
		return 0
	}
	if a[2] < uint64(n) {
		n = int64(a[2])
	}
	if !mappedRange(c, a[1], uint64(n), emu.ProtWrite) {
		return -EFAULT
	}
	if err := c.B.MemWrite(a[1], data[f.pos:f.pos+n]); err != nil {
		return -EFAULT
	}
	f.pos += n
	if tracing {
		c.traceRead(f, a[0], a[1], a[2], before, n)
	}
	return n
}

func sysClose(c *Context, a [6]uint64) int64 {
	if c.fdTable()[int32(a[0])] == nil {
		return -EBADF
	}
	delete(c.fdTable(), int32(a[0]))
	return 0
}

func sysPipe2(c *Context, a [6]uint64) int64 {
	pipefd := a[0]
	if a[1] & ^uint64(pipeNonblock|0x80000) != 0 {
		return -EINVAL
	}
	if pipefd == 0 || !mappedRange(c, pipefd, 8, emu.ProtWrite) {
		return -EFAULT
	}
	pair := &pipePair{}
	t := c.fdTable()
	readFd := c.allocFd()
	if readFd < 0 {
		return -24
	}
	t[readFd] = &openFile{path: "pipe", pipe: pair, pipeRead: true, pipeFlags: a[1]}
	writeFd := c.allocFd()
	if writeFd < 0 {
		delete(t, readFd)
		return -24
	}
	t[writeFd] = &openFile{path: "pipe", pipe: pair, pipeFlags: a[1]}
	var buf [8]byte
	binary.LittleEndian.PutUint32(buf[0:], uint32(readFd))
	binary.LittleEndian.PutUint32(buf[4:], uint32(writeFd))
	if err := c.B.MemWrite(pipefd, buf[:]); err != nil {
		delete(t, readFd)
		delete(t, writeFd)
		return -EFAULT
	}
	return 0
}

func (c *Context) readPipe(f *openFile, buf, n uint64, before int64) int64 {
	return c.waitPipeRead(f, func() int64 { return readPipeAvailable(c, f, buf, n, before) })
}

func (c *Context) writePipe(f *openFile, buf, n uint64) int64 {
	if f == nil || f.pipe == nil || f.pipeRead {
		return -EBADF
	}
	if n == 0 {
		return 0
	}
	if !c.pipeHasEndpoint(f.pipe, true) {
		return -32
	} // EPIPE; SIGPIPE delivery is separate.
	if !mappedRange(c, buf, n, emu.ProtRead) {
		return -EFAULT
	}
	data, err := c.B.MemRead(buf, n)
	if err != nil || uint64(len(data)) != n {
		return -EFAULT
	}
	f.pipe.data = append(f.pipe.data, data...)
	f.pos += int64(len(data))
	return int64(len(data))
}

func sysReadv(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.pipe != nil {
		return c.waitPipeRead(f, func() int64 { return c.readPipeVector(f, a[1], a[2]) })
	}
	iov, cnt := a[1], a[2]
	if cnt > 1024 {
		return -EINVAL
	}
	if cnt == 0 {
		return 0
	}
	if !mappedRange(c, iov, cnt*16, emu.ProtRead) {
		return -EFAULT
	}
	entries, err := c.B.MemRead(iov, cnt*16)
	if err != nil || uint64(len(entries)) != cnt*16 {
		return -EFAULT
	}
	var requested uint64
	for i := uint64(0); i < cnt; i++ {
		n := binary.LittleEndian.Uint64(entries[i*16+8:])
		if n > uint64(1<<63-1)-requested {
			return -EINVAL
		}
		requested += n
	}
	total := int64(0)
	for i := uint64(0); i < cnt; i++ {
		ent := entries[i*16 : i*16+16]
		base := binary.LittleEndian.Uint64(ent[0:])
		ln := binary.LittleEndian.Uint64(ent[8:])
		if ln == 0 {
			continue
		}
		n := sysRead(c, [6]uint64{a[0], base, ln})
		if n < 0 {
			if total == 0 {
				return n
			}
			break
		}
		total += n
		if uint64(n) < ln {
			break
		}
	}
	return total
}

func sysClone(c *Context, a [6]uint64) int64 {
	const (
		cloneVM     = 0x100
		cloneThread = 0x10000
	)
	flags := a[0]
	if flags&(cloneVM|cloneThread) != cloneVM|cloneThread || c.CloneThread == nil {
		return -ENOSYS
	}
	tid, ok := c.CloneThread(flags, a[1], a[3])
	if !ok || tid <= 0 {
		return -EAGAIN
	}
	return int64(tid)
}

func sysGetrusage(c *Context, a [6]uint64) int64 {
	who, usage := a[0], a[1]
	// RUSAGE_SELF=0, CHILDREN=-1, THREAD=1 (argument is a signed int).
	selector := int32(who)
	if selector != 0 && selector != -1 && selector != 1 {
		return -EINVAL
	}
	if usage == 0 || c.B == nil || !mappedRange(c, usage, 144, emu.ProtWrite) {
		return -EFAULT
	}
	// ru_utime/ru_stime at offsets 0 and 16 carry the measured guest CPU time;
	// every other field stays zero because nothing measures it. The two CPU
	// fields must agree with times() and the CPU clocks, so they are filled from
	// the same accounting rather than from the host clock.
	var buf [144]byte
	tid := 0
	if c.CurrentTID != nil {
		tid = c.CurrentTID()
	}
	// RUSAGE_THREAD reports the calling thread; SELF and CHILDREN report the
	// process. There is no measured per-child accounting, so CHILDREN keeps
	// zeros rather than restating the parent's total as if it were the child's.
	if selector != -1 {
		d, ok := c.guestCPUTime(tid, selector == 1)
		if ok {
			setTimeval(buf[0:], d)  // ru_utime
			setTimeval(buf[16:], 0) // ru_stime: no separate system-time measurement
		}
	}
	if err := c.B.MemWrite(usage, buf[:]); err != nil {
		return -EFAULT
	}
	return 0
}

// setTimeval writes a struct timeval (two signed 64-bit fields on AArch64) at
// the start of b.
func setTimeval(b []byte, d time.Duration) {
	sec := int64(d / time.Second)
	usec := int64(d%time.Second) / 1000
	binary.LittleEndian.PutUint64(b[0:], uint64(sec))
	binary.LittleEndian.PutUint64(b[8:], uint64(usec))
}

func (c *Context) elapsed() (int64, int64) {
	if c.Epoch != 0 {
		return 1, 0
	}
	if c.timeStart.IsZero() {
		c.timeStart = time.Now()
	}
	d := time.Since(c.timeStart)
	return int64(d / time.Second), int64(d % time.Second)
}
