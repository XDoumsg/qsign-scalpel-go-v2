package kernel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	guestprofile "github.com/sisi0318/gonidbg/profile"
	"path"
	"time"
)

func sysMkdirat(c *Context, a [6]uint64) int64 {
	name, e := c.filePathAt(a[0], c.readCStr(a[1]))
	if e != 0 {
		return e
	}
	dir, err := c.directory(name)
	if err != nil && errnoFromError(err, ENOENT) != ENOENT {
		return -int64(errnoFromError(err, ENOENT))
	}
	if dir != nil {
		return -EEXIST
	}
	if _, _, err := c.resolveFile(name); err == nil {
		return -EEXIST
	} else if errnoFromError(err, ENOENT) != ENOENT {
		return -int64(errnoFromError(err, ENOENT))
	}
	if e := c.requireDirectory(path.Dir(name)); e != 0 {
		return e
	}
	f := c.newFileObject(name, nil)
	f.dir, f.relocated = true, true
	return 0
}

func sysRenameat(c *Context, a [6]uint64) int64 {
	oldPath, errOld := c.filePathAt(a[0], c.readCStr(a[1]))
	newPath, errNew := c.filePathAt(a[2], c.readCStr(a[3]))
	if errOld != 0 {
		return errOld
	}
	if errNew != 0 {
		return errNew
	}
	sourceDir, dirErr := c.directory(oldPath)
	if dirErr != nil {
		return -int64(errnoFromError(dirErr, ENOENT))
	}
	if sourceDir != nil {
		return c.renameDirectory(sourceDir, newPath)
	}
	destDir, dirErr := c.directory(newPath)
	if dirErr != nil && errnoFromError(dirErr, ENOENT) != ENOENT {
		return -int64(errnoFromError(dirErr, ENOENT))
	}
	if destDir != nil {
		return -21
	}
	object, _, err := c.resolveFile(oldPath)
	if err == nil {
		if oldPath == newPath {
			return 0
		}
		dest, _, destErr := c.resolveFile(newPath)
		if destErr != nil && errnoFromError(destErr, ENOENT) != ENOENT {
			return -int64(errnoFromError(destErr, ENOENT))
		}
		if dest != nil {
			dest.deleted = true
		}
		c.fileObjects[oldPath] = nil
		c.fileObjects[newPath] = object
		delete(c.wstore(), oldPath)
		delete(c.wstore(), newPath)
		object.path, object.relocated = newPath, true
		if object.overlay {
			c.wstore()[newPath] = object.data
		}
		return 0
	}
	if errnoFromError(err, ENOENT) != ENOENT {
		return -int64(errnoFromError(err, ENOENT))
	}
	if a[1] != 0 && a[1] == a[3] {
		c.renameProbePtr = a[1]
		c.renameProbePath = oldPath
	} else if oldPath != "" && oldPath == newPath {
		c.renameProbePath = oldPath
	}
	return -ENOENT
}

func sysUnlinkat(c *Context, a [6]uint64) int64 {
	if a[2]&^uint64(0x200) != 0 {
		return -EINVAL
	}
	name, e := c.filePathAt(a[0], c.readCStr(a[1]))
	if e != 0 {
		return e
	}
	dir, err := c.directory(name)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	if dir != nil {
		if a[2]&0x200 == 0 {
			return -21
		}
		if name == "/" {
			return -16
		}
		entries, err := c.directoryEntries(dir)
		if err != nil {
			return -int64(errnoFromError(err, ENOENT))
		}
		if len(entries) != 0 {
			return -39
		}
		dir.deleted = true
		c.fileObjects[name] = nil
		delete(c.dirs, name)
		return 0
	}
	f, _, err := c.resolveFile(name)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	if a[2]&0x200 != 0 {
		return -20
	}
	f.deleted = true
	if c.fileObjects != nil {
		c.fileObjects[name] = nil
	}
	delete(c.wstore(), name)
	return 0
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
	path, e := c.filePathAt(a[0], c.readCStr(a[1]))
	if e != 0 {
		return e
	}
	dir, err := c.directory(path)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	if dir != nil {
		return 0
	}
	_, _, err = c.resolveFile(path)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	return 0
}

func writeStat(c *Context, addr uint64, size int64, isDir bool, objects ...*fileObject) {
	var st [128]byte
	binary.LittleEndian.PutUint32(st[20:], 1) // st_nlink
	if len(objects) > 0 && objects[0] != nil {
		binary.LittleEndian.PutUint64(st[8:], objects[0].inode)
		if objects[0].deleted {
			binary.LittleEndian.PutUint32(st[20:], 0)
		}
	}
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
		writeStat(c, a[1], 4096, true, f.object)
		return 0
	}
	if f.chardev {
		writeStat(c, a[1], 0, false)
		return 0
	}
	writeStat(c, a[1], int64(len(c.fileData(f))), false, f.object)
	return 0
}

func sysNewfstatat(c *Context, a [6]uint64) int64 {
	path, e := c.filePathAt(a[0], c.readCStr(a[1]))
	if e != 0 {
		return e
	}
	dir, err := c.directory(path)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	if dir != nil {
		writeStat(c, a[2], 4096, true, dir)
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> dir\n", path)
		}
		return 0
	}
	if _, known := c.fileObjects[path]; !known && ((c.renameProbePtr != 0 && a[1] == c.renameProbePtr) || (c.renameProbePath != "" && (path == c.renameProbePath || path == ""))) {
		writeStat(c, a[2], 0, false)
		if c.Verbose {
			fmt.Printf("[newfstatat] %q -> rename probe placeholder\n", path)
		}
		return 0
	}
	object, data, err := c.resolveFile(path)
	if err != nil {
		return -int64(errnoFromError(err, ENOENT))
	}
	size := int64(len(data))
	writeStat(c, a[2], size, false, object)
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
	if fd < 0 {
		return -24
	}
	c.fdTable()[fd] = &openFile{path: "socket", chardev: true, socket: &socketState{}}
	return int64(fd)
}

func sysConnect(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.socket == nil {
		return -ENOTSOCK
	}
	family, path := sockaddr(c, a[1], a[2])
	// AF_UNIX (1). libfekit connects a local socket while signing. No listener
	// exists for it here, so report the error a real kernel would: the connect
	// fails, the descriptor keeps that error, and poll() reports it immediately
	// instead of leaving the caller to wait out its timeout. Reporting success
	// for a socket that can never become ready makes the caller retry forever.
	if family == 1 {
		f.path = path
		f.socket.conn = connFailed
		f.socket.connErrno = ENOENT
		return -ENOENT
	}
	f.socket.conn = connFailed
	f.socket.connErrno = EPERM
	return -EPERM
}

func sockaddr(c *Context, addr, length uint64) (uint16, string) {
	if c == nil || c.B == nil || addr == 0 || length < 2 || length > 256 {
		return 0, ""
	}
	data, err := c.B.MemRead(addr, length)
	if err != nil || len(data) < 2 {
		return 0, ""
	}
	family := binary.LittleEndian.Uint16(data[:2])
	if family != 1 || len(data) <= 2 {
		return family, ""
	}
	path := data[2:]
	if i := bytes.IndexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	return family, string(path)
}

func sysSendto(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.socket == nil {
		return -ENOTSOCK
	}
	// A socket whose connect failed has no transport to carry the bytes. Real
	// kernels report the connection error instead of a successful short write.
	if f.socket.conn == connFailed {
		return -int64(f.socket.connErrno)
	}
	// Report the bytes as sent. The local socket has no peer; a short write
	// would just make libfekit retry the same property probe.
	return int64(a[2])
}

func sysRecvfrom(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	if f.socket == nil {
		return -ENOTSOCK
	}
	if f.socket.conn == connFailed {
		return -int64(f.socket.connErrno)
	}
	// No peer/transport exists. Lack of incoming data is not peer EOF.
	// Blocking socket receive still requires scheduler/transport support.
	return -EAGAIN
}

func sysExitGroup(c *Context, a [6]uint64) int64 {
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
	if want == 0 || want < BrkBase || want > ^uint64(0)-(memory.PageSize-1) {
		return int64(c.brkCur)
	}
	if hi, lo := pageUp(want), pageUp(c.brkCur); hi > lo {
		if !c.addressSpaceAllows(hi-lo, 0, 0) {
			return int64(c.brkCur)
		}
		if c.Mem != nil {
			if err := c.Mem.Map(lo, hi-lo, emu.ProtRead|emu.ProtWrite, "[heap]"); err != nil {
				return int64(c.brkCur)
			}
		}
		if err := c.B.MemMap(lo, hi-lo, emu.ProtRead|emu.ProtWrite); err != nil {
			if c.Mem != nil {
				c.Mem.Munmap(lo, hi-lo)
			}
			return int64(c.brkCur)
		}
	} else if hi < lo {
		if err := c.B.MemUnmap(hi, lo-hi); err != nil {
			return int64(c.brkCur)
		}
		if c.Mem != nil {
			c.Mem.Munmap(hi, lo-hi)
		}
	}
	c.brkCur = want
	return int64(want)
}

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
	var sec, nsec int64
	// Linux clockid_t is a signed 32-bit int, even on AArch64.
	switch int32(a[0]) {
	case 0, 5: // REALTIME, REALTIME_COARSE
		now := c.nowTime()
		sec, nsec = now.Unix(), int64(now.Nanosecond())
	case 1, 4, 6, 7: // MONOTONIC, RAW, COARSE, BOOTTIME
		// The virtual process has no suspend or NTP adjustment model.
		if c.timeStart.IsZero() {
			c.timeStart = time.Now()
		}
		d := time.Since(c.timeStart)
		sec, nsec = int64(d/time.Second), int64(d%time.Second)
	case 2, 3: // PROCESS_CPUTIME_ID, THREAD_CPUTIME_ID
		// Guest CPU time comes from measured guest work, never from the host
		// clock: a guest that sleeps or blocks must not accrue CPU time here.
		// When the backend cannot measure work at all (it has no WorkCounter),
		// the explicit zero model stays in place rather than a fabricated value.
		tid := 0
		if c.CurrentTID != nil {
			tid = c.CurrentTID()
		}
		d, ok := c.guestCPUTime(tid, int32(a[0]) == 3)
		if !ok {
			// No measurement available: both CPU clocks remain zero, consistent
			// with times() and getrusage().
			break
		}
		sec, nsec = int64(d/time.Second), int64(d%time.Second)
	default:
		return -EINVAL
	}
	if int32(a[0]) == 5 || int32(a[0]) == 6 {
		nsec = nsec / 1000000 * 1000000
	}
	if a[1] == 0 || c.B == nil || !mappedRange(c, a[1], 16, emu.ProtWrite) {
		return -EFAULT
	}
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:], uint64(sec))
	binary.LittleEndian.PutUint64(b[8:], uint64(nsec))
	if err := c.B.MemWrite(a[1], b[:]); err != nil {
		return -EFAULT
	}
	return 0
}

func sysGettimeofday(c *Context, a [6]uint64) int64 {
	if a[0] != 0 && !mappedRange(c, a[0], 16, emu.ProtWrite) {
		return -EFAULT
	}
	if a[1] != 0 && !mappedRange(c, a[1], 8, emu.ProtWrite) {
		return -EFAULT
	}
	now := c.nowTime()
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:], uint64(now.Unix()))
	binary.LittleEndian.PutUint64(b[8:], uint64(now.Nanosecond()/1000)) // usec
	if a[0] != 0 {
		if err := c.B.MemWrite(a[0], b[:]); err != nil {
			return -EFAULT
		}
	}
	if a[1] != 0 {
		// Linux legacy timezone struct: minuteswest=0, dsttime=0 (UTC).
		var timezone [8]byte
		if err := c.B.MemWrite(a[1], timezone[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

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
	addr, size := a[0], a[1]
	if addr%memory.PageSize != 0 || size == 0 || size > ^uint64(0)-(memory.PageSize-1) {
		return -EINVAL
	}
	size = pageUp(size)
	if addr+size < addr {
		return -EINVAL
	}
	// Linux permits holes. Backends may reject them, so unmap only live
	// intersections. Commit each successful backend operation to the ledger.
	regions := append([]memory.Region(nil), c.Mem.Regions()...)
	for _, r := range regions {
		lo, hi := addr, addr+size
		if lo < r.Addr {
			lo = r.Addr
		}
		if hi > r.End() {
			hi = r.End()
		}
		if lo >= hi {
			continue
		}
		// Shared mappings are detached from their shared object, which flushes the
		// buffer back to the file once its last mapping goes away. They were never
		// private backend mappings, so they must not take the private unmap path.
		if shared, err := c.unmapShared(lo, hi-lo); err != nil {
			return -5 // EIO: the shared buffer could not be written back
		} else if shared {
			c.Mem.Munmap(lo, hi-lo)
			c.unmapFileBacking(lo, hi-lo)
			continue
		}
		if err := c.B.MemUnmap(lo, hi-lo); err != nil {
			return -EINVAL
		}
		c.Mem.Munmap(lo, hi-lo)
		c.unmapFileBacking(lo, hi-lo)
	}
	return 0
}

func sysMprotect(c *Context, a [6]uint64) int64 {
	addr, size := a[0], a[1]
	if addr%memory.PageSize != 0 || a[2]&^uint64(7) != 0 {
		return -EINVAL
	}
	if size == 0 {
		return 0
	}
	if size > ^uint64(0)-(memory.PageSize-1) {
		return -12
	} // ENOMEM
	size = pageUp(size)
	if !mappedRange(c, addr, size, 0) {
		return -12
	}
	prot := int(a[2])
	if region, ok := c.Mem.Find(addr); ok && isModuleRegion(region) && prot&emu.ProtExec == 0 {
		return -EINVAL
	}
	if err := c.B.MemProtect(addr, size, prot); err != nil {
		return -EPERM
	}
	// Coverage was validated above; commit bookkeeping only after the backend.
	if err := c.Mem.Protect(addr, size, prot); err != nil {
		return -12
	}
	return 0
}

func isModuleRegion(region memory.Region) bool {
	switch region.Desc {
	case "alloc", "mmap", "mmap-fixed", "mmap-anonymous", "[stack]", "[tls]":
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

func sysUname(c *Context, a [6]uint64) int64 {
	var buf [6 * 65]byte
	set := func(i int, s string) { copy(buf[i*65:i*65+64], s) }
	for i, field := range guestprofile.Uname() {
		set(i, field)
	}
	c.B.MemWrite(a[0], buf[:])
	return 0
}

func sysSysinfo(c *Context, a [6]uint64) int64 {
	if a[0] == 0 || !mappedRange(c, a[0], 112, emu.ProtWrite) {
		return -EFAULT
	}
	var st [112]byte
	put := func(off int, v uint64) { binary.LittleEndian.PutUint64(st[off:], v) }
	put(0, 1000)                               // uptime (s)
	put(32, 4*1024*1024*1024)                  // totalram
	put(40, 2*1024*1024*1024)                  // freeram
	binary.LittleEndian.PutUint16(st[80:], 64) // procs
	binary.LittleEndian.PutUint32(st[104:], 1) // mem_unit (bytes)
	if err := c.B.MemWrite(a[0], st[:]); err != nil {
		return -EFAULT
	}
	return 0
}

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
		return -20
	}
	if f.pos < 0 {
		return -EINVAL
	}
	if f.object != nil {
		entries, err := c.directoryEntries(f.object)
		if err != nil {
			return -int64(errnoFromError(err, ENOENT))
		}
		f.entries = entries
	}
	data := encodeDirents64(f.entries)
	c.stampDirectoryInodes(f, data)
	if f.pos >= int64(len(data)) {
		if c.Verbose {
			fmt.Printf("[getdents64] %q -> EOF\n", f.path)
		}
		return 0
	}
	limit := len(data)
	if a[2] < uint64(limit) {
		limit = int(a[2])
	}
	if limit == 0 {
		return -EINVAL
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
	if !mappedRange(c, a[1], uint64(n), emu.ProtWrite) {
		return -EFAULT
	}
	if err := c.B.MemWrite(a[1], remaining[:n]); err != nil {
		return -EFAULT
	}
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
		// linux_dirent64 has 19 header bytes, a NUL terminator, then 8-byte alignment.
		reclen := uint16((20 + len(name) + 7) &^ 7)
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

func sysGetcwd(c *Context, a [6]uint64) int64 {
	cwd := []byte("/\x00")
	if uint64(len(cwd)) > a[1] {
		return -ERANGE
	}
	if a[0] == 0 || !mappedRange(c, a[0], uint64(len(cwd)), emu.ProtWrite) {
		return -EFAULT
	}
	if err := c.B.MemWrite(a[0], cwd); err != nil {
		return -EFAULT
	}
	return int64(len(cwd))
}

func sysPrlimit64(c *Context, a [6]uint64) int64 {
	// ARM64 pid_t/resource arguments are 32-bit, even in 64-bit registers.
	resource := uint32(a[1])
	if resource >= 16 { // Linux RLIM_NLIMITS
		return -EINVAL
	}
	pid := int(int32(a[0]))
	if pid != 0 {
		exists := pid > 0 && (pid == c.Pid || int64(pid) == c.tid())
		if c.ThreadExists != nil {
			exists = pid > 0 && c.ThreadExists(pid)
		}
		if !exists {
			return -3 // ESRCH: only guest tasks exist in this model.
		}
	}
	if newLimit := a[2]; newLimit != 0 {
		if c.B == nil || !mappedRange(c, newLimit, 16, 1) {
			return -EFAULT
		}
		b, err := c.B.MemRead(newLimit, 16)
		if err != nil || len(b) != 16 {
			return -EFAULT
		}
		newSoft := binary.LittleEndian.Uint64(b[:8])
		newHard := binary.LittleEndian.Uint64(b[8:])
		if newSoft > newHard {
			return -EINVAL
		}
		current, supported := c.ResourceLimit(resource)
		if !supported {
			return -ENOSYS
		}
		if newHard > current.Hard && c.uid() != 0 {
			return -EPERM
		}
		if old := a[3]; old != 0 {
			if !mappedRange(c, old, 16, 2) {
				return -EFAULT
			}
			var out [16]byte
			binary.LittleEndian.PutUint64(out[0:], current.Soft)
			binary.LittleEndian.PutUint64(out[8:], current.Hard)
			if err := c.B.MemWrite(old, out[:]); err != nil {
				return -EFAULT
			}
		}
		if c.resourceLimits == nil {
			c.resourceLimits = make(map[uint32]ResourceLimit)
		}
		c.resourceLimits[resource] = ResourceLimit{Soft: newSoft, Hard: newHard}
		return 0
	}
	limit, supported := c.ResourceLimit(resource)
	if !supported {
		return -ENOSYS
	}
	cur, max := limit.Soft, limit.Hard
	if old := a[3]; old != 0 {
		if c.B == nil || !mappedRange(c, old, 16, 2) {
			return -EFAULT
		}
		var b [16]byte
		binary.LittleEndian.PutUint64(b[0:], cur)
		binary.LittleEndian.PutUint64(b[8:], max)
		if err := c.B.MemWrite(old, b[:]); err != nil {
			return -EFAULT
		}
	}
	return 0
}

func sysIoctl(c *Context, a [6]uint64) int64 {
	if c.Verbose {
		fmt.Printf("[ioctl] fd=%d req=0x%x -> 0\n", a[0], a[1])
	}
	return 0
}
