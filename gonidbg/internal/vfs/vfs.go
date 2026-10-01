// Package vfs is the guest-visible filesystem. Bionic libc (which we emulate)
// opens real paths during startup — /system/lib64/libc.so, /proc/self/maps,
// /dev/__properties__, /system/build.prop, etc. The VFS resolves those guest
// paths to either an extracted sdk23 asset (see go/assets) or synthetic
// content. This mirrors unidbg's AndroidResolver + the IOResolver chain.
package vfs

import (
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// VFS maps guest absolute paths to host bytes.
type VFS struct {
	assetRoot string                            // host dir holding android/sdk23/...
	synth     map[string]func() ([]byte, error) // guest path -> generator
	pid       int
	ppid      int
	uid       int32
	procName  string // emulated process name (/proc/self/cmdline, status)
	readDir   func(guest string) ([]DirEntry, bool, error)
	// fallback is consulted after directories and before synth + asset mappings.
	// (content, true, err) supplies/denies a path; (nil, false, nil) falls
	// through. Set by the emulator from Config.FileResolver.
	fallback func(guest string) ([]byte, bool, error)
}

// SetFallback installs the host app's IOResolver, consulted before built-in
// synthetic + asset mappings so it can supply or deny guest paths.
func (v *VFS) SetFallback(fn func(guest string) ([]byte, bool, error)) { v.fallback = fn }

// SetDirExists installs an optional resolver for directory existence checks.
func (v *VFS) SetDirExists(fn func(guest string) bool) {
	if fn == nil {
		v.readDir = nil
		return
	}
	v.readDir = func(guest string) ([]DirEntry, bool, error) {
		if !fn(guest) {
			return nil, false, nil
		}
		return nil, true, nil
	}
}

// DirEntry is one guest-visible directory entry.
type DirEntry struct {
	Name string
	Dir  bool
}

// SetReadDir installs an optional resolver for directory enumeration.
func (v *VFS) SetReadDir(fn func(guest string) ([]DirEntry, bool, error)) { v.readDir = fn }

// ReadDir returns synthetic directory entries when a resolver knows the path.
func (v *VFS) ReadDir(guest string) ([]DirEntry, bool, error) {
	guest = path.Clean(guest)
	if v.readDir == nil {
		return nil, false, nil
	}
	return v.readDir(guest)
}

// IsDir reports whether a guest path is a known directory.
func (v *VFS) IsDir(guest string) bool {
	_, ok, err := v.ReadDir(guest)
	return ok && err == nil
}

// New roots the VFS at the extracted asset directory (the parent of
// "android/sdk23"). sdk level 23, ARM64 => lib64. procName is the emulated
// process name reported via /proc/self/*; empty falls back to a default.
func New(assetRoot string, pid int, ppid int, procName string) *VFS {
	if procName == "" {
		procName = "com.gonidbg.app"
	}
	if ppid <= 0 {
		ppid = 2032
	}
	v := &VFS{assetRoot: assetRoot, pid: pid, ppid: ppid, procName: procName, synth: map[string]func() ([]byte, error){}}
	v.SetUID(0)
	v.registerSynthetic()
	return v
}

// SetUID sets the synthetic process credentials. As with Config.UID and the
// syscall layer, non-positive values use the default Android application UID.
func (v *VFS) SetUID(uid int32) {
	if uid <= 0 {
		uid = 10000
	}
	v.uid = uid
}

// guest path -> host asset path. Returns "" if no static mapping.
func (v *VFS) hostPath(guest string) string {
	guest = path.Clean(guest)
	sdk := filepath.Join(v.assetRoot, "android", "sdk23")
	switch {
	case strings.HasPrefix(guest, "/system/lib64/"):
		return filepath.Join(sdk, "lib64", path.Base(guest))
	case strings.HasPrefix(guest, "/apex/com.android.runtime/lib64/"):
		return filepath.Join(sdk, "lib64", path.Base(guest))
	case guest == "/dev/__properties__":
		return filepath.Join(sdk, "dev", "__properties__")
	case guest == "/proc/stat":
		return filepath.Join(sdk, "proc", "stat")
	case strings.HasPrefix(guest, "/system/usr/share/zoneinfo/"):
		return filepath.Join(sdk, "system", "usr", "share", "zoneinfo", path.Base(guest))
	}
	return ""
}

// Read returns the bytes backing a guest path, checking directories, the host
// app's resolver, synthetic generators, then static asset mappings.
func (v *VFS) Read(guest string) ([]byte, error) {
	guest = path.Clean(guest)
	if v.IsDir(guest) {
		return []byte{}, nil
	}
	// The host app's resolver wins (unidbg's IOResolver runs before the built-in
	// /proc generators) so it can override e.g. /proc/self/maps with a curated
	// blob. Only consulted when set (Config.FileResolver), so default behavior is
	// unchanged.
	if v.fallback != nil {
		if data, ok, err := v.fallback(guest); ok {
			return data, err
		}
	}
	if gen, ok := v.synth[guest]; ok {
		return gen()
	}
	if hp := v.hostPath(guest); hp != "" {
		return os.ReadFile(hp)
	}
	return nil, fmt.Errorf("vfs: no such file: %s", guest)
}

// Exists reports whether a guest path resolves (for faccessat/stat).
func (v *VFS) Exists(guest string) bool {
	guest = path.Clean(guest)
	if v.IsDir(guest) {
		return true
	}
	if v.fallback != nil {
		if _, ok, err := v.fallback(guest); ok {
			return err == nil
		}
	}
	if _, ok := v.synth[guest]; ok {
		return true
	}
	if hp := v.hostPath(guest); hp != "" {
		_, err := os.Stat(hp)
		return err == nil
	}
	return false
}

// registerSynthetic installs the /proc/self and properties files bionic reads.
// These mirror what unidbg's ByteArrayFileIO / driver resolvers synthesize.
func (v *VFS) registerSynthetic() {
	v.synth["/proc/self/cmdline"] = func() ([]byte, error) {
		return append([]byte(v.procName), 0), nil
	}
	v.synth["/proc/self/status"] = func() ([]byte, error) {
		comm := v.procName // /proc/*/status Name is the (≤15 char) comm
		if len(comm) > 15 {
			comm = comm[len(comm)-15:]
		}
		return []byte(fmt.Sprintf("Name:\t%s\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%d\t%d\t%d\t%d\n", comm, v.pid, v.ppid, v.uid, v.uid, v.uid, v.uid)), nil
	}
	// /proc/self/maps is filled by the loader once modules are mapped; a stub
	// keeps early reads from failing.
	v.synth["/proc/self/maps"] = func() ([]byte, error) { return []byte{}, nil }
	v.synth["/proc/self/auxv"] = func() ([]byte, error) { return []byte{}, nil }
	v.synth["/proc/sys/kernel/random/boot_id"] = func() ([]byte, error) {
		return []byte("00000000-0000-0000-0000-000000000000\n"), nil
	}
}

// SetMaps lets the loader publish the real /proc/self/maps after mapping.
func (v *VFS) SetMaps(content string) {
	v.synth["/proc/self/maps"] = func() ([]byte, error) { return []byte(content), nil }
}

// SetMapsGenerator refreshes the maps snapshot on each open. Application
// FileResolver overrides retain their existing precedence.
func (v *VFS) SetMapsGenerator(fn func() string) {
	v.synth["/proc/self/maps"] = func() ([]byte, error) { return []byte(fn()), nil }
}

// SetAuxv publishes the guest auxiliary vector as /proc/self/auxv.
func (v *VFS) SetAuxv(entries [][2]uint64) {
	data := make([]byte, 0, (len(entries)+1)*16)
	for _, entry := range entries {
		var pair [16]byte
		binary.LittleEndian.PutUint64(pair[0:8], entry[0])
		binary.LittleEndian.PutUint64(pair[8:16], entry[1])
		data = append(data, pair[:]...)
	}
	data = append(data, make([]byte, 16)...)
	v.synth["/proc/self/auxv"] = func() ([]byte, error) { return append([]byte(nil), data...), nil }
}
