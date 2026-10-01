package kernel

import (
	"io"

	"github.com/sisi0318/gonidbg/internal/emu"
	"github.com/sisi0318/gonidbg/internal/memory"
	"github.com/sisi0318/gonidbg/internal/randomsource"
)

const (
	grndNonblock  = 1
	grndRandom    = 2
	grndInsecure  = 4
	maxRandomRead = uint64(0x7ffff000) // Linux MAX_RW_COUNT on a 4 KiB guest.
)

// sysGetrandomChecked is the replacement handler for SYS_getrandom. The
// dispatch owner must wire it in; the legacy handler lives in syscall_filesystem.go.
func sysGetrandomChecked(c *Context, a [6]uint64) int64 {
	flags := uint32(a[2]) // Linux's flags argument is unsigned int.
	if flags & ^uint32(grndNonblock|grndRandom|grndInsecure) != 0 || flags&(grndRandom|grndInsecure) == grndRandom|grndInsecure {
		return -EINVAL
	}
	// Host crypto/rand is already seeded. NONBLOCK and RANDOM therefore use
	// the same ready source; INSECURE does not require weaker output.
	return readRandomBytes(c, a[0], a[1], c.RandomSource)
}

func isRandomDevice(path string) bool {
	return path == "/dev/urandom" || path == "/dev/random"
}

// readRandomDevice is called by read/readv before the generic character-device
// EOF branch. The open owner must create a chardev descriptor for these paths.
func readRandomDevice(c *Context, f *openFile, addr, count uint64) (int64, bool) {
	if f == nil || !f.chardev || !isRandomDevice(f.path) {
		return 0, false
	}
	return readRandomBytes(c, addr, count, c.RandomSource), true
}

// readRandomBytes uses page-sized buffers regardless of the guest count. Guest
// VA is passed through unchanged, including when a backend translates VA to IPA.
func readRandomBytes(c *Context, addr, count uint64, source io.Reader) int64 {
	if count == 0 {
		return 0
	}
	if source == nil {
		// Standalone kernel contexts retain the secure default too.
		if c.RandomSource == nil {
			c.RandomSource = randomsource.New("")
		}
		source = c.RandomSource
	}
	if count > maxRandomRead {
		count = maxRandomRead
	}
	if addr == 0 || addr > ^uint64(0)-count {
		return -EFAULT
	}
	var buf [memory.PageSize]byte
	var done uint64
	fail := func(errno int64) int64 {
		if done != 0 {
			return int64(done)
		}
		return -errno
	}
	for done < count {
		pos := addr + done
		n := uint64(memory.PageSize) - pos%memory.PageSize
		if n > count-done {
			n = count - done
		}
		// Backend host writes may bypass guest page protections.
		if c.Mem != nil {
			r, ok := c.Mem.Find(pos)
			if !ok || r.Prot&emu.ProtWrite == 0 || r.End()-pos < n {
				return fail(EFAULT)
			}
		}
		if _, err := io.ReadFull(source, buf[:n]); err != nil {
			return fail(5) // EIO: host entropy source failure.
		}
		if err := c.B.MemWrite(pos, buf[:n]); err != nil {
			return fail(EFAULT)
		}
		done += n
	}
	return int64(done)
}
