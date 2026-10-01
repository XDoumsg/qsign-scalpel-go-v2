package kernel

import (
	"syscall"
	"testing"

	"github.com/sisi0318/gonidbg/internal/vfs"
)

func TestRegisterFileIdentityBoundaries(t *testing.T) {
	fs := vfs.New("", 1, 1, "test")
	denied := false
	fs.SetFallback(func(p string) ([]byte, bool, error) {
		if p != "/data/lib.so" {
			return nil, false, nil
		}
		if denied {
			return nil, true, syscall.EACCES
		}
		return []byte("ELF"), true, nil
	})
	c := &Context{VFS: fs}
	for _, p := range []string{"", "relative.so", "/", "/proc/self/maps", "/sys/test", "/dev/zero", "/data/missing.so", "/data/lib.so\n"} {
		if h, err := c.RegisterFileIdentity(p); h != nil || err == nil {
			t.Fatalf("accepted %q", p)
		}
	}
	h, err := c.RegisterFileIdentity("/data/./lib.so")
	if err != nil {
		t.Fatal(err)
	}
	name, ino, deleted := h.Snapshot()
	if name != "/data/lib.so" || ino == 0 || deleted {
		t.Fatal(name, ino, deleted)
	}
	again, err := c.RegisterFileIdentity(name)
	if err != nil || again.object != h.object {
		t.Fatal("registration changed inode", err)
	}
	denied = true
	if got, err := c.RegisterFileIdentity(name); got != nil || err == nil {
		t.Fatal("bypassed denial")
	}
	if _, held, _ := h.Snapshot(); held != ino {
		t.Fatal("lost held inode")
	}
	denied = false
	c.fileObjects[name] = nil
	if got, err := c.RegisterFileIdentity(name); got != nil || err == nil {
		t.Fatal("resurrected tombstone")
	}
	if len(c.fileMappings) != 0 || len(c.files) != 0 {
		t.Fatal("identity registration allocated backing or descriptor")
	}
}
