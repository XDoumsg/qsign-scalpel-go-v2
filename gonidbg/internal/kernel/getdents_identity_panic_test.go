package kernel

import (
	"encoding/binary"
	"errors"
	"github.com/sisi0318/gonidbg/internal/vfs"
	"testing"
)

// A resolver that cannot name an entry must not abort getdents. In the QSign
// 9.1.16 path the native-library directory enumerates 173 entries while only
// libfekit.so/libwtecdh.so are individually resolvable; the unresolved ones are
// reported by a fail-fast resolver that panics. d_ino stamping is decorative,
// so the enumeration must still complete with inode 0 for those entries.
func TestGetdentsStampSurvivesResolverPanic(t *testing.T) {
	panicErr := errors.New("path is in a modeled Android namespace but no resolver supplied it")
	v := vfs.New("", 1, 1, "test")
	v.SetFallback(func(p string) ([]byte, bool, error) {
		if p == "/native/libgood.so" {
			return []byte("ok"), true, nil
		}
		if p == "/native/libbad.so" {
			panic(panicErr)
		}
		return nil, false, nil
	})
	c := &Context{VFS: v}
	dir := c.newFileObject("/native", nil)
	dir.dir = true

	data := encodeDirents64([]vfs.DirEntry{{Name: "libbad.so"}, {Name: "libgood.so"}})

	// Must not propagate the resolver panic.
	c.stampDirectoryInodes(&openFile{object: dir, dir: true}, data)

	// The unresolvable entry keeps inode 0 and a valid cookie.
	badOff := 48
	if reclen := int(binary.LittleEndian.Uint16(data[badOff+16:])); reclen <= 0 {
		t.Fatalf("bad entry reclen=%d", reclen)
	}
	if ino := binary.LittleEndian.Uint64(data[badOff:]); ino != 0 {
		t.Fatalf("panicking entry inode=%d want 0", ino)
	}
	if next := binary.LittleEndian.Uint64(data[badOff+8:]); next == 0 {
		t.Fatal("panicking entry lost its d_off cookie")
	}

	// The resolvable entry that follows is still stamped, proving the loop
	// continued past the panicking record rather than bailing out.
	goodOff := 48 + int(binary.LittleEndian.Uint16(data[48+16:]))
	ino := binary.LittleEndian.Uint64(data[goodOff:])
	obj, _, err := c.resolveFile("/native/libgood.so")
	if err != nil || obj == nil {
		t.Fatalf("resolve libgood.so: obj=%v err=%v", obj, err)
	}
	if ino == 0 || ino != obj.inode {
		t.Fatalf("good entry inode=%d want %d", ino, obj.inode)
	}
}

// The same containment applies to a panicking directory resolver.
func TestGetdentsStampSurvivesDirResolverPanic(t *testing.T) {
	v := vfs.New("", 1, 1, "test")
	v.SetReadDir(func(p string) ([]vfs.DirEntry, bool, error) {
		if p == "/native/sub" {
			panic(errors.New("directory resolver failure"))
		}
		return nil, false, nil
	})
	c := &Context{VFS: v}
	dir := c.newFileObject("/native", nil)
	dir.dir = true

	data := encodeDirents64([]vfs.DirEntry{{Name: "sub", Dir: true}})
	c.stampDirectoryInodes(&openFile{object: dir, dir: true}, data)

	if ino := binary.LittleEndian.Uint64(data[48:]); ino != 0 {
		t.Fatalf("panicking dir entry inode=%d want 0", ino)
	}
}
