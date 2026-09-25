package kernel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"time"
)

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
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	family, path := sockaddr(c, a[1], a[2])
	// AF_UNIX (1). 9.3.70 libfekit polls a local socket during sign; failing
	// the connect leaves that thread retrying until the session task times out.
	if family == 1 {
		f.path = path
		return 0
	}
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
	// Report the bytes as sent. The local socket has no peer; a short write
	// would just make libfekit retry the same property probe.
	return int64(a[2])
}

func sysPpoll(c *Context, a [6]uint64) int64 {
	// No emulated socket peer ever becomes readable. A zero timeout tells the
	// caller immediately; honoring its sleep would stall the sign task.
	_ = a
	return 0
}

func sysRecvfrom(c *Context, a [6]uint64) int64 {
	f := c.fdTable()[int32(a[0])]
	if f == nil {
		return -EBADF
	}
	return 0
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
	} else if hi < lo {
		if err := c.B.MemUnmap(hi, lo-hi); err != nil {
			return int64(c.brkCur)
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

func sysGetcwd(c *Context, a [6]uint64) int64 {
	cwd := []byte("/\x00")
	if uint64(len(cwd)) > a[1] {
		return -ERANGE
	}
	c.B.MemWrite(a[0], cwd)
	return int64(len(cwd))
}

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

func sysIoctl(c *Context, a [6]uint64) int64 {
	if c.Verbose {
		fmt.Printf("[ioctl] fd=%d req=0x%x -> 0\n", a[0], a[1])
	}
	return 0
}
